// The node's record of accepted tickets, and their settlement. Research prototype (issue #441).
//
// This is the credit counterpart of the RLN spent set, with two differences. Entries live until
// the pool's claim deadline instead of two epochs, and each one holds the whole proof, because it
// is the node's only claim to payment. Losing the file loses the money and reopens the tickets.

import { closeSync, existsSync, fsyncSync, openSync, readFileSync, truncateSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { reconstructSecret } from "../../../packages/node/lib/rln.mjs";
import { toSolidityTicket } from "./credit.mjs";

export const MAX_BATCH = 32; // CreditPool.MAX_BATCH

function fsyncDirectory(path) {
  const fd = openSync(dirname(path), "r");
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

export function makeCreditLedger({ path = null } = {}) {
  const entries = new Map(); // nullifier -> { ticket, digest, at, state: accepted | settled | rejected }
  const conflicts = new Map(); // nullifier -> the same shape: the first second share seen

  function apply(r) {
    if (r.op === "settled" || r.op === "rejected") {
      (r.conflict ? conflicts : entries).get(r.nullifier).state = r.op;
      return;
    }
    if (r.op !== "accept" && r.op !== "conflict") throw new Error("unknown record");
    const target = r.op === "accept" ? entries : conflicts;
    target.set(r.ticket.publicSignals.nullifier, { ticket: r.ticket, digest: r.digest, at: r.at, state: "accepted" });
  }

  let fd = null;
  if (path) {
    if (existsSync(path)) {
      const bytes = readFileSync(path);
      // A record counts once its newline is on disk. A torn tail was never acknowledged, so drop
      // it. Anything else unreadable is lost money, so refuse to start.
      const end = bytes.lastIndexOf(10) + 1;
      const lines = bytes.subarray(0, end).toString("utf8").split("\n").slice(0, -1);
      lines.forEach((line, i) => {
        try {
          apply(JSON.parse(line));
        } catch {
          throw new Error(`credit ledger ${path}: record ${i + 1} is corrupt; move the file aside only if you accept losing its claims`);
        }
      });
      if (end < bytes.length) truncateSync(path, end);
    }
    fd = openSync(path, "a", 0o600);
    fsyncDirectory(path);
  }

  let failed = false;
  function commit(record) {
    // After a failed write the file may end in half a record. Appending to it would corrupt it.
    if (failed) throw new Error("credit ledger is closed after a write failure");
    if (fd !== null) {
      try {
        const line = Buffer.from(JSON.stringify(record) + "\n");
        for (let off = 0; off < line.length;) off += writeSync(fd, line, off);
        fsyncSync(fd);
      } catch (e) {
        failed = true;
        throw e;
      }
    }
    apply(record);
  }

  // Synchronous on purpose: no await separates the lookup from the durable write.
  function accept({ ticket, digest, at }) {
    const { nullifier, x, y } = ticket.publicSignals;
    const seen = entries.get(nullifier);
    if (!seen) {
      commit({ op: "accept", ticket, digest, at });
      return { outcome: "first" };
    }
    const first = seen.ticket.publicSignals;
    if (first.x === x) return { outcome: "replay" };
    // Two points on one line. Keep the second proof: the pool pays for it out of the bond.
    if (!conflicts.has(nullifier)) commit({ op: "conflict", ticket, digest, at });
    return { outcome: "conflict", secret: reconstructSecret(first, { x, y }) };
  }

  // Accepted entries before conflicts, so a batch never presents a second share first.
  function pending() {
    const open = (map, conflict) => [...map].filter(([, e]) => e.state === "accepted").map(([nullifier, e]) => ({ nullifier, conflict, ...e }));
    return [...open(entries, false), ...open(conflicts, true)];
  }

  return {
    accept,
    pending,
    markSettled: ({ nullifier, conflict }) => commit({ op: "settled", nullifier, conflict }),
    // Never claimable, so never submitted again. The entry stays: it still blocks a second sale.
    markRejected: ({ nullifier, conflict }, reason) => commit({ op: "rejected", nullifier, conflict, reason }),
    size: () => entries.size,
    close() { if (fd !== null) closeSync(fd); fd = null; failed = true; },
  };
}

// Redeem everything pending. `pool` is an ethers Contract whose runner pays the gas; the credit
// goes to `operator` whoever sends it. When a batch would revert, dry runs find the bad tickets and
// the rest still go in one transaction. Work without a successful receipt stays pending, and a
// repeat is harmless, because the pool skips a ticket it has already settled.
export async function settle({ ledger, pool, operator, confirmations = 1 }) {
  // With 0, ethers returns before the transaction is mined and a lost claim would look settled.
  if (!Number.isSafeInteger(confirmations) || confirmations < 1) throw new RangeError("settle: confirmations must be a positive integer");
  const result = { settled: 0, transactions: 0, rejected: [] };
  const argsOf = (batch) => [operator, batch.map((e) => e.digest), batch.map((e) => toSolidityTicket(e.ticket))];

  function reject(entry, reason) {
    // Only BadProof is a property of the ticket itself. An unknown root can be a lagging RPC or a
    // deposit waiting to be mined again, and an operator can stake again, so those stay pending.
    const terminal = reason === "BadProof";
    if (terminal) ledger.markRejected(entry, reason);
    result.rejected.push({ nullifier: entry.nullifier, reason, terminal });
  }

  async function claimable(batch) {
    try {
      await pool.claimBatch.staticCall(...argsOf(batch));
      return batch;
    } catch (e) {
      if (e.code !== "CALL_EXCEPTION") throw e; // the RPC failed, not the ticket
      const reason = e.revert?.name ?? "reverted";
      // These are about the operator or the clock: splitting the batch would not help.
      if (batch.length === 1 || reason === "NotOperator" || reason === "ClaimsClosed") {
        for (const entry of batch) reject(entry, reason);
        return [];
      }
      const half = batch.length >> 1;
      return [...(await claimable(batch.slice(0, half))), ...(await claimable(batch.slice(half)))];
    }
  }

  async function claim(all) {
    const batch = await claimable(all);
    if (batch.length === 0) return;
    const receipt = await (await pool.claimBatch(...argsOf(batch))).wait(confirmations);
    if (receipt?.status !== 1) throw new Error("settle: no successful receipt for the claim; its tickets stay pending");
    result.transactions += 1;
    for (const e of batch) ledger.markSettled(e);
    result.settled += batch.length;
  }
  const all = ledger.pending();
  for (let i = 0; i < all.length; i += MAX_BATCH) await claim(all.slice(i, i + MAX_BATCH));
  return result;
}
