// Node-side admission of one credit ticket. Research prototype for issue #441 Track B.
//
// Order follows CONTRIBUTING.md: every cheap refusal first, Groth16 last, then one synchronous
// ledger transition. A ticket is money, so the rule here is stricter than for an RLN slot: accept
// only what CreditPool.claimBatch will also accept. Anything the JavaScript verifier tolerates
// and the EVM refuses is free service for whoever finds it.

import { readFileSync } from "node:fs";
import { bn254 } from "@noble/curves/bn254.js";
import * as snarkjs from "snarkjs";
import { isWireField } from "../../../packages/node/lib/rln-field.mjs";
import { validateSessionInit } from "../../../packages/node/lib/session-tickets.mjs";
import { BUILTIN_VKEY_PATH, builtinArtifactId } from "../../../packages/node/lib/zk-artifacts.mjs";
import { CREDIT_SCHEME, CREDIT_VERSION, claimSignal, creditDigest, termOf, ticketNullifier } from "./credit.mjs";

export const MAX_TICKET_TTL_SECONDS = 300;

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BASE_FIELD = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const SIGNALS = ["y", "root", "nullifier", "x", "externalNullifier"];
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isCoordinate = (v) => typeof v === "string" && /^(?:0|[1-9][0-9]{0,76})$/.test(v) && BigInt(v) < BASE_FIELD;
const isPair = (v) => Array.isArray(v) && v.length === 3 && isCoordinate(v[0]) && isCoordinate(v[1]);

// The claim sends affine (x, y) only, and the EVM precompiles refuse a coordinate >= q and a G2
// point outside the subgroup. snarkjs reduces coordinates, honours the z it is given and checks
// only that G2 points are on the curve. So each of those is a proof we could verify and not cash.
export function isClaimableProof(proof) {
  if (!isObject(proof) || !isPair(proof.pi_a) || !isPair(proof.pi_c)) return false;
  if (proof.pi_a[2] !== "1" || proof.pi_c[2] !== "1") return false;
  const b = proof.pi_b;
  if (!Array.isArray(b) || b.length !== 3 || !b.every((l) => Array.isArray(l) && l.length === 2)) return false;
  if (b[2][0] !== "1" || b[2][1] !== "0" || ![...b[0], ...b[1]].every(isCoordinate)) return false;
  try {
    const fp2 = (l) => ({ c0: BigInt(l[0]), c1: BigInt(l[1]) });
    bn254.G2.Point.fromAffine({ x: fp2(b[0]), y: fp2(b[1]) }).assertValidity();
    return true;
  } catch {
    return false;
  }
}

/// Every nullifier the pool has already seen, and every one a slashed note could still produce.
/// `pool` is an ethers Contract. Read to the chain HEAD, not to a confirmed block: a reorg can only
/// make this refuse too much for a while, but a late answer here is free service.
export async function seenNullifiers({ pool, chainId, fromBlock = 0, toBlock = "latest" }) {
  const seen = new Set();
  for (const name of ["TicketClaimed", "RefundRequested", "RefundFinalized"]) {
    for (const e of await pool.queryFilter(pool.filters[name](), fromBlock, toBlock)) seen.add(e.args.nullifier.toString());
  }
  const term = termOf({ chainId, pool: await pool.getAddress() });
  const slashed = new Map(); // one event per conflict, so a note can appear many times
  for (const e of await pool.queryFilter(pool.filters.NoteSlashed(), fromBlock, toBlock)) slashed.set(e.args.identityCommitment, e.args.secret);
  for (const [identityCommitment, secret] of slashed) {
    const { tickets } = await pool.notes(identityCommitment);
    for (let i = 0; i < Number(tickets); i++) seen.add(ticketNullifier(secret, term, i).toString());
  }
  return seen;
}

/// config: { chainId, pool, operator, onion, spendDeadline }.
/// roots:  () => Set of decimal roots from CONFIRMED Deposited events. A deposit that is reorged
///         out after service is a ticket that cannot be claimed.
/// seen:   () => Set of decimal nullifiers from seenNullifiers(), kept current by the caller.
///         Required: without it a holder can refund every ticket and then spend them all here.
/// ledger: makeCreditLedger().
export function makeCreditAdmission({ config, roots, seen, ledger, now = () => Math.floor(Date.now() / 1000), verifyProof = snarkjs.groth16.verify }) {
  if (typeof seen !== "function") throw new TypeError("credit admission: `seen` (on-chain nullifiers) is required");
  const vkey = JSON.parse(readFileSync(BUILTIN_VKEY_PATH, "utf8"));
  const artifact = builtinArtifactId();
  const term = termOf(config).toString();
  const pool = config.pool.toLowerCase();
  const operator = config.operator.toLowerCase();
  const revoked = new Set();
  const refuse = (reason) => ({ ok: false, reason });

  // NoteSlashed publishes the secret. From then on anyone can prove that note's tickets, so
  // refuse all of them by nullifier.
  function revokeNote({ secret, tickets }) {
    for (let i = 0; i < tickets; i++) revoked.add(ticketNullifier(BigInt(secret), BigInt(term), i).toString());
  }

  // Both of these can change while a pairing runs, so admit() asks them twice.
  function timeRefusal(expires, t) {
    if (t >= config.spendDeadline) return "credit-term-ended";
    if (expires <= t) return "credit-expired";
    return null;
  }
  function spentRefusal(nullifier) {
    if (revoked.has(nullifier)) return "credit-revoked";
    if (seen().has(nullifier)) return "credit-already-on-chain";
    return null;
  }

  function checkCheap(env) {
    if (!isObject(env) || !isObject(env.credit)) return refuse("credit-malformed");
    if (env.v !== 4) return refuse("credit-envelope-version");
    const c = env.credit;
    if (c.v !== CREDIT_VERSION) return refuse("credit-version");
    if (c.scheme !== CREDIT_SCHEME) return refuse("credit-scheme");
    if (typeof c.pool !== "string" || !ADDRESS_RE.test(c.pool) || typeof c.operator !== "string" || !ADDRESS_RE.test(c.operator)) return refuse("credit-malformed");
    if (c.chainId !== config.chainId || c.pool.toLowerCase() !== pool) return refuse("credit-wrong-pool");
    if (c.operator.toLowerCase() !== operator) return refuse("credit-wrong-operator");
    const session = validateSessionInit(env.session);
    if (!session.ok) return refuse(session.reason);
    if (env.session.gateway !== config.onion) return refuse("session-wrong-gateway");

    const t = now();
    if (!Number.isSafeInteger(c.expires) || c.expires < 0) return refuse("credit-malformed");
    const late = timeRefusal(c.expires, t);
    if (late) return refuse(late);
    if (c.expires > t + MAX_TICKET_TTL_SECONDS) return refuse("credit-expiry-too-far");

    const snark = isObject(env.proof) ? env.proof.snarkProof : null;
    const ps = isObject(snark) ? snark.publicSignals : null;
    if (!isObject(ps) || !SIGNALS.every((k) => isWireField(ps[k]))) return refuse("invalid-proof");
    if (ps.externalNullifier !== term) return refuse("credit-wrong-term");
    const digest = creditDigest({ session: env.session, expires: c.expires });
    if (claimSignal({ ...config, digest }).toString() !== ps.x) return refuse("credit-not-bound");
    if (!roots().has(ps.root)) return refuse("wrong-credit-root");
    const spent = spentRefusal(ps.nullifier);
    if (spent) return refuse(spent);
    if (env.artifact !== artifact) return refuse("artifact-unknown");
    if (!isClaimableProof(snark.proof)) return refuse("invalid-proof");
    return { ok: true, digest, session, expires: c.expires, bookDigest: env.session.ticketBookDigest, ticket: { proof: snark.proof, publicSignals: Object.fromEntries(SIGNALS.map((k) => [k, ps[k]])) } };
  }

  async function admit(env) {
    const cheap = checkCheap(env);
    if (!cheap.ok) return cheap;
    const { ticket, digest, session, expires, bookDigest } = cheap;
    let valid = false;
    try {
      valid = await verifyProof(vkey, SIGNALS.map((k) => ticket.publicSignals[k]), ticket.proof);
    } catch { /* a malformed point is an invalid proof */ }
    if (!valid) return refuse("invalid-proof");
    // The pairing took time: the ticket may have expired, or a slash, claim or refund landed. One
    // reading of the clock decides and is recorded. Nothing below awaits.
    const at = now();
    const changed = timeRefusal(expires, at) ?? spentRefusal(ticket.publicSignals.nullifier);
    if (changed) return refuse(changed);

    // Synchronous and durable before the caller opens a book: of two concurrent spends of one
    // ticket exactly one gets here first, and a crash after service cannot lose the claim.
    let r;
    try {
      r = ledger.accept({ ticket, digest, at });
    } catch {
      return refuse("credit-ledger-unavailable"); // no durable claim, no service
    }
    if (r.outcome === "conflict") return { ...refuse("credit-double-spend"), secret: r.secret };
    return { ok: true, replay: r.outcome === "replay", nullifier: ticket.publicSignals.nullifier, classId: session.classId, policy: session.policy, bookDigest };
  }

  return { admit, revokeNote };
}
