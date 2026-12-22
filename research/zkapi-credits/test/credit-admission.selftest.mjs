// Credit admission and the claim ledger, with real Groth16 proofs and no chain.
//   node research/zkapi-credits/test/credit-admission.selftest.mjs

import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bn254 } from "@noble/curves/bn254.js";
import { FIELD } from "../../../packages/node/lib/rln-field.mjs";
import { calculateSignalHash, cleanUp, currentEpoch, identitySecretOf, identityFor, newGroup, proveForSlot, rateCommitmentOf, verifySessionEnvelope } from "../../../packages/node/lib/rln.mjs";
import { sessionSignal } from "../../../packages/node/lib/session-tickets.mjs";
import { MAX_TICKET_TTL_SECONDS, isClaimableProof, makeCreditAdmission } from "../lib/admission.mjs";
import { noteLeaf, proveTicket, termOf } from "../lib/credit.mjs";
import { makeCreditLedger, settle } from "../lib/ledger.mjs";
import { makeChecks, newSession, spend } from "./harness.mjs";

const { ok, failures } = makeChecks();
const T0 = Math.floor(Date.now() / 1000);
const config = {
  chainId: 31337,
  pool: "0x0000000000000000000000000000000000C4ED17",
  operator: "0x00000000000000000000000000000000000A11CE",
  onion: "a".repeat(56) + ".onion",
  spendDeadline: T0 + 86400,
};
const note = { secret: 111n, tickets: 8 };
const leaves = [noteLeaf(222n, 32), noteLeaf(note.secret, note.tickets)];
const roots = () => new Set([newGroup(leaves).root.toString()]);
const work = mkdtempSync(join(tmpdir(), "credit-"));
const clone = (v) => JSON.parse(JSON.stringify(v));

let clock = T0;
let pairings = 0;
const node = (over = {}) => makeCreditAdmission({ config, roots, seen: () => new Set(), ledger: makeCreditLedger(), now: () => clock, ...over });
const expires = T0 + 120;

async function main() {
  console.log("credit admission:");
  const path = join(work, "ledger.jsonl");
  const ledger = makeCreditLedger({ path });
  const a = node({ ledger });
  const env = await spend({ config, note, index: 0, leaves, expires });

  // ---- accept, replay, double spend ----
  const first = await a.admit(env);
  ok(first.ok && !first.replay && first.classId === "research-v2", "a valid ticket is admitted and names its session class");
  const again = await a.admit(env);
  ok(again.ok && again.replay && ledger.size() === 1, "the exact envelope again is a replay of the same book, not a second sale");
  const twice = await a.admit(await spend({ config, note, index: 0, leaves, expires }));
  ok(!twice.ok && twice.reason === "credit-double-spend", "the same ticket for another session is refused");
  ok(twice.secret === note.secret.toString(), "the two shares recover the note secret");

  const [r1, r2] = await Promise.all([
    spend({ config, note, index: 1, leaves, expires }),
    spend({ config, note, index: 1, leaves, expires }),
  ]);
  const race = await Promise.all([a.admit(r1), a.admit(r2)]);
  ok(race.filter((r) => r.ok).length === 1, "two simultaneous spends of one ticket buy exactly one book");
  ok((await a.admit(await spend({ config, note, index: 2, leaves, expires }))).ok, "another ticket of the same note is admitted");

  // ---- cheap refusals: none may reach the pairing ----
  const cheap = node({ verifyProof: async () => { pairings++; return true; } });
  const refused = async (reason, msg, change) => {
    const e = clone(env);
    change(e);
    const r = await cheap.admit(e);
    ok(!r.ok && r.reason === reason, `${msg} -> ${reason}${r.reason === reason ? "" : ` (got ${r.reason})`}`);
  };
  await refused("credit-envelope-version", "another envelope version", (e) => { e.v = 5; });
  await refused("credit-version", "another credit version", (e) => { e.credit.v = 2; });
  await refused("credit-scheme", "another scheme", (e) => { e.credit.scheme = "zkapi-v2"; });
  await refused("credit-wrong-pool", "another pool", (e) => { e.credit.pool = config.operator; });
  await refused("credit-wrong-pool", "another chain", (e) => { e.credit.chainId = 1; });
  await refused("credit-wrong-operator", "another operator", (e) => { e.credit.operator = config.pool; });
  await refused("session-wrong-gateway", "another node's onion", (e) => { e.session.gateway = "b".repeat(56) + ".onion"; });
  await refused("session-digest", "swapped commitments", (e) => { e.session.ticketCommitments.reverse(); });
  await refused("credit-not-bound", "a different session nonce", (e) => { e.session.nonce = "0".repeat(32); });
  await refused("credit-not-bound", "a different class", (e) => { e.session.class = "research-v1"; });
  await refused("credit-not-bound", "a stretched expiry", (e) => { e.credit.expires += 1; });
  await refused("credit-expiry-too-far", "an expiry beyond the limit", (e) => { e.credit.expires = T0 + MAX_TICKET_TTL_SECONDS + 1; });
  await refused("credit-wrong-term", "another term", (e) => { e.proof.snarkProof.publicSignals.externalNullifier = "7"; });
  await refused("wrong-credit-root", "an unknown root", (e) => { e.proof.snarkProof.publicSignals.root = "7"; });
  await refused("invalid-proof", "nullifier + field modulus", (e) => { const p = e.proof.snarkProof.publicSignals; p.nullifier = (BigInt(p.nullifier) + FIELD).toString(); });
  await refused("artifact-unknown", "an unknown artifact id", (e) => { e.artifact = "rln-0000000000000000"; });
  for (const junk of [null, 1, "x", [], {}, { v: 4 }, { v: 4, credit: [] }, { v: 4, credit: null }]) {
    if ((await cheap.admit(junk)).ok) ok(false, `junk admitted: ${JSON.stringify(junk)}`);
  }
  for (const key of Object.keys(env)) {
    for (const bad of [null, 1, "x", [], {}]) {
      const r = await cheap.admit({ ...clone(env), [key]: bad });
      if (r.ok) ok(false, `${key} = ${JSON.stringify(bad)} was admitted`);
    }
  }
  clock = expires;
  await refused("credit-expired", "a ticket at its expiry", () => {});
  clock = config.spendDeadline;
  await refused("credit-term-ended", "a ticket after the spend deadline", () => {});
  clock = T0;
  ok(pairings === 0, "no refusal above, and no junk field, reached the pairing");

  // ---- proofs that verify here but could not be cashed ----
  const proof = env.proof.snarkProof.proof;
  ok(isClaimableProof(proof), "an honest proof is claimable");
  const shape = (change) => { const p = clone(proof); change(p); return isClaimableProof(p); };
  const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
  ok(!shape((p) => { p.pi_a[0] = (BigInt(p.pi_a[0]) + Q).toString(); }), "a coordinate + base field modulus is refused");
  ok(!shape((p) => { p.pi_a[2] = "2"; }), "a projective G1 point is refused");
  ok(!shape((p) => { p.pi_b[2] = ["2", "0"]; }), "a projective G2 point is refused");
  ok(!shape((p) => { p.pi_b = "x"; }) && !isClaimableProof(null), "a malformed proof is refused without throwing");
  const { Fp2 } = bn254.fields;
  const b = bn254.G2.Point.CURVE().b;
  let twist = null;
  for (let i = 1n; !twist; i++) {
    const x = { c0: i, c1: 0n };
    try { twist = { x, y: Fp2.sqrt(Fp2.add(Fp2.mul(Fp2.sqr(x), x), b)) }; } catch { /* no point at this x */ }
  }
  const limbs = (v) => [v.c0.toString(), v.c1.toString()];
  ok(!shape((p) => { p.pi_b = [limbs(twist.x), limbs(twist.y), ["1", "0"]]; }), "a G2 point on the curve but outside the subgroup is refused");

  const forged = clone(env);
  forged.proof.snarkProof.publicSignals.y = "5";
  ok((await node().admit(forged)).reason === "invalid-proof", "a tampered share fails the real pairing");

  // ---- separation from staked admission ----
  const member = identityFor(note.secret);
  const staked = newGroup([rateCommitmentOf(member, 8)]);
  const session = newSession(config.onion);
  const signal = sessionSignal({ gateway: session.gateway, classId: session.class, nonce: session.nonce, ticketBookDigest: session.ticketBookDigest });
  const epochProof = await proveForSlot(note.secret, currentEpoch(), 0, signal, { group: staked, limit: 8 });
  const stakedEnv = { v: 4, session, artifact: epochProof.artifact, proof: epochProof.proof };
  const stakedRoots = [staked.root.toString()];
  ok((await verifySessionEnvelope(stakedEnv, stakedRoots, Date.now(), { gatewayOnion: config.onion })).ok, "control: the staked session envelope passes staked admission");
  ok((await a.admit({ ...stakedEnv, credit: env.credit })).reason === "credit-wrong-term", "a staked epoch proof cannot pay for a credit session");
  const asStaked = await verifySessionEnvelope(env, [...roots(), ...stakedRoots], Date.now(), { gatewayOnion: config.onion });
  ok(!asStaked.ok && asStaked.reason === "stale-external-nullifier", "a credit ticket cannot pass staked admission, even with its root trusted");
  const s = identitySecretOf(member);
  const sameSecret = await proveTicket({ secret: s, tickets: 8, index: 0, leaves: [noteLeaf(s, 8)], term: termOf(config), x: calculateSignalHash(signal) });
  ok(sameSecret.publicSignals.nullifier !== epochProof.nullifier && sameSecret.publicSignals.y !== epochProof.share.y, "one secret used on both paths gives unrelated nullifiers and shares");

  // ---- revocation ----
  const revoker = node();
  revoker.revokeNote({ secret: note.secret.toString(), tickets: note.tickets });
  ok((await revoker.admit(env)).reason === "credit-revoked", "a slashed note's tickets are refused by nullifier");

  // ---- tickets the pool has already seen ----
  const { nullifier } = env.proof.snarkProof.publicSignals;
  const onChain = new Set([nullifier]);
  pairings = 0;
  const watcher = node({ seen: () => onChain, verifyProof: async () => { pairings++; return true; } });
  ok((await watcher.admit(env)).reason === "credit-already-on-chain" && pairings === 0, "a ticket already claimed or refunded on chain is refused before the pairing");
  onChain.clear();
  const lateLedger = makeCreditLedger();
  const late = node({ seen: () => onChain, ledger: lateLedger, verifyProof: async () => { onChain.add(nullifier); return true; } });
  ok((await late.admit(env)).reason === "credit-already-on-chain" && lateLedger.size() === 0, "a refund that lands during the pairing is seen before the ledger write");
  let missing = "";
  try { node({ seen: undefined }); } catch (e) { missing = e.message; }
  ok(/`seen`/.test(missing), "admission cannot be built without the on-chain nullifiers");

  // ---- the clock moves while the pairing runs ----
  const slow = async (msg, reason, to, over = {}) => {
    clock = T0;
    const slowLedger = makeCreditLedger();
    const r = await node({ ledger: slowLedger, verifyProof: async () => { clock = to; return true; }, ...over }).admit(env);
    clock = T0;
    ok(!r.ok && r.reason === reason && slowLedger.size() === 0, `${msg} -> ${reason}, nothing recorded`);
  };
  await slow("a ticket that expires during the pairing", "credit-expired", expires);
  await slow("a spend deadline that passes during the pairing", "credit-term-ended", T0 + 60, { config: { ...config, spendDeadline: T0 + 60 } });
  const timed = makeCreditLedger();
  await node({ ledger: timed, verifyProof: async () => { clock = T0 + 7; return true; } }).admit(env);
  clock = T0;
  ok(timed.pending()[0]?.at === T0 + 7, "the ledger records the time that was checked after the pairing");

  // ---- settlement against a scripted pool ----
  // `bad` maps a nullifier to the error it causes; `receipt` is what wait() returns.
  const fakePool = ({ bad = {}, receipt = { status: 1 } } = {}) => {
    const sent = [];
    const claimBatch = async (_op, _digests, tickets) => { sent.push(tickets.length); return { wait: async () => receipt }; };
    claimBatch.staticCall = async (_op, _digests, tickets) => {
      const name = tickets.map((t) => bad[t.nullifier]).find(Boolean);
      if (name) throw Object.assign(new Error(name), { code: "CALL_EXCEPTION", revert: { name } });
    };
    return { claimBatch, sent };
  };
  const fill = (l, count) => {
    for (let i = 1; i <= count; i++) {
      const t = clone(env.proof.snarkProof);
      t.publicSignals.nullifier = String(i);
      l.accept({ ticket: t, digest: "0x" + "00".repeat(32), at: T0 });
    }
    return l;
  };
  const attempt = (l, pool, over = {}) => settle({ ledger: l, pool, operator: config.operator, ...over }).then((r) => r, (e) => ({ error: e.message }));
  for (const confirmations of [0, -1, 1.5, "1", null]) {
    const l = fill(makeCreditLedger(), 2);
    const p = fakePool({ receipt: null });
    const r = await attempt(l, p, { confirmations });
    ok(/positive integer/.test(r.error) && p.sent.length === 0 && l.pending().length === 2, `confirmations: ${JSON.stringify(confirmations)} is refused before anything is sent`);
  }
  for (const [what, receipt] of [["no", null], ["a reverted", { status: 0 }]]) {
    const l = fill(makeCreditLedger(), 2);
    const r = await attempt(l, fakePool({ receipt }));
    ok(/no successful receipt/.test(r.error) && l.pending().length === 2, `${what} receipt settles nothing; the tickets stay pending`);
  }
  const rejectPath = join(work, "rejected.jsonl");
  const mixed = fill(makeCreditLedger({ path: rejectPath }), 32);
  const poisoned = fakePool({ bad: { 5: "BadProof", 20: "UnknownRoot" } });
  const r32 = await attempt(mixed, poisoned);
  ok(r32.settled === 30 && poisoned.sent.join() === "30", "two bad tickets in a batch of 32: the other 30 go in one transaction");
  ok(r32.rejected.find((r) => r.nullifier === "5").terminal && !r32.rejected.find((r) => r.nullifier === "20").terminal, "a bad proof is terminal, an unknown root is not");
  mixed.close();
  const reopened = makeCreditLedger({ path: rejectPath });
  ok(reopened.pending().map((e) => e.nullifier).join() === "20" && reopened.size() === 32, "after a restart the rejected ticket is not retried, and its nullifier is still spent");
  const recovered = await attempt(reopened, fakePool());
  ok(recovered.settled === 1 && reopened.pending().length === 0, "the unknown root is retried and settles once the root is known");
  reopened.close();
  const exited = fill(makeCreditLedger(), 3);
  const gone = await attempt(exited, fakePool({ bad: { 1: "NotOperator" } }));
  ok(gone.settled === 0 && gone.rejected.length === 3 && exited.pending().length === 3, "an unbonded operator loses no claims: they stay pending");

  // ---- durability ----
  ledger.close();
  const before = ledger.pending().length;
  const restarted = makeCreditLedger({ path });
  ok(restarted.pending().length === before && before === 5, "a restart keeps three accepted tickets and two conflicts");
  ok((await node({ ledger: restarted }).admit(env)).replay === true, "a restart does not reopen a spent ticket");
  restarted.close();
  appendFileSync(path, '{"op":"accept","tick');
  const torn = makeCreditLedger({ path });
  ok(torn.pending().length === before, "a torn last record is dropped");
  torn.markSettled(torn.pending()[0]);
  torn.close();
  const afterTorn = makeCreditLedger({ path });
  ok(afterTorn.pending().length === before - 1, "records written after a torn tail are readable");
  afterTorn.close();
  writeFileSync(path, "garbage\n");
  let threw = "";
  try { makeCreditLedger({ path }); } catch (e) { threw = e.message; }
  ok(/record 1 is corrupt/.test(threw), "a corrupt record stops the start instead of losing claims silently");
  const unsaved = await node({ ledger: torn }).admit(await spend({ config, note, index: 3, leaves, expires }));
  ok(unsaved.reason === "credit-ledger-unavailable", "a ticket that cannot be written down is refused, not served");
}

try {
  await main();
} catch (e) {
  ok(false, `threw: ${e.stack}`);
} finally {
  rmSync(work, { recursive: true, force: true });
  cleanUp();
}
console.log(failures() ? `FAIL: ${failures()} credit admission check(s)` : "PASS: credit admission");
process.exit(failures() ? 1 : 0);
