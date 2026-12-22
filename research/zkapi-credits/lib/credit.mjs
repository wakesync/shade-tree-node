// Credit tickets: the encodings CreditPool.sol and the node must agree on, and the prover.
// Research prototype for issue #441 Track B (docs/design/ZKAPI-CREDIT-ADMISSION.md).
//
// A ticket is the repo's RLN statement with messageId = ticket index and an external nullifier
// fixed for one pool. Circuit, keys and tree are the production ones, unchanged.

import { join } from "node:path";
import { AbiCoder, getAddress, keccak256, toUtf8Bytes } from "ethers";
import { poseidon1, poseidon2, poseidon3 } from "poseidon-lite";
import * as snarkjs from "snarkjs";
import { newGroup } from "../../../packages/node/lib/rln.mjs";
import { RLN_DIR, builtinArtifactId } from "../../../packages/node/lib/zk-artifacts.mjs";

export const CREDIT_VERSION = 1;
export const CREDIT_SCHEME = "rln-ticket-v1";
export const CREDIT_DIGEST_PREFIX = "shade-tree:credit:v1\n";

const abi = AbiCoder.defaultAbiCoder();
// 248 bits, so always below the BN254 scalar field without a modulo bias.
const hashToField = (types, values) => BigInt(keccak256(abi.encode(types, values))) >> 8n;

export const termOf = ({ chainId, pool }) =>
  hashToField(["string", "uint256", "address"], ["SHADENET_CREDIT_TERM_V1", chainId, pool]);
export const claimSignal = ({ chainId, pool, operator, digest }) =>
  hashToField(["string", "uint256", "address", "address", "bytes32"], ["SHADENET_CREDIT_CLAIM_V1", chainId, pool, operator, digest]);
export const refundSignal = ({ chainId, pool, recipient }) =>
  hashToField(["string", "uint256", "address", "address"], ["SHADENET_CREDIT_REFUND_V1", chainId, pool, recipient]);
export const bondContext = ({ chainId, pool, identityCommitment, recipient }) =>
  keccak256(abi.encode(["string", "uint256", "address", "uint256", "address"], ["SHADENET_CREDIT_BOND_V1", chainId, pool, identityCommitment, recipient]));

// What the ticket buys. Every field has a strict grammar checked by the caller (session-tickets.mjs
// validateSessionInit, admission.mjs), so the newline framing is injective. `session.nonce` is 128
// random bits: the digest goes on chain at claim time and must not let anyone test for an onion.
export function creditDigest({ session, expires }) {
  return keccak256(toUtf8Bytes(
    `${CREDIT_DIGEST_PREFIX}${session.gateway}\n${session.class}\n${session.nonce}\n${session.ticketBookDigest}\n${expires}`
  ));
}

export const identityCommitmentOf = (secret) => poseidon1([secret]);
export const noteLeaf = (secret, tickets) => poseidon2([poseidon1([secret]), BigInt(tickets)]);
export const ticketNullifier = (secret, term, index) => poseidon1([poseidon3([secret, term, BigInt(index)])]);

// leaves: every note leaf in deposit order, rebuilt from the pool's Deposited events. Never ask a
// server for one note's path: the question names the note.
export async function proveTicket({ secret, tickets, index, leaves, term, x }) {
  if (!Number.isInteger(index) || index < 0 || index >= tickets) throw new Error("credit: ticket index out of range");
  const group = newGroup(leaves);
  const position = group.indexOf(noteLeaf(secret, tickets));
  if (position === -1) throw new Error("credit: note is not in the tree");
  const path = group.generateMerkleProof(position);
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    {
      identitySecret: secret,
      userMessageLimit: BigInt(tickets),
      messageId: BigInt(index),
      pathElements: path.siblings,
      identityPathIndex: path.pathIndices,
      x,
      externalNullifier: term,
    },
    join(RLN_DIR, "rln.wasm"),
    join(RLN_DIR, "rln_final.zkey")
  );
  const [y, root, nullifier, xOut, externalNullifier] = publicSignals;
  return { proof, publicSignals: { y, root, nullifier, x: xOut, externalNullifier } };
}

export function buildCreditEnvelope({ session, chainId, pool, operator, expires, ticket }) {
  return {
    v: 4,
    credit: { v: CREDIT_VERSION, scheme: CREDIT_SCHEME, chainId, pool: getAddress(pool), operator: getAddress(operator), expires },
    session,
    artifact: builtinArtifactId(),
    proof: { snarkProof: ticket },
  };
}

// The CreditPool.Ticket tuple. The G2 limbs are swapped for the EVM precompile.
export function toSolidityTicket({ proof, publicSignals }) {
  const { pi_a: a, pi_b: b, pi_c: c } = proof;
  return {
    a: [a[0], a[1]],
    b: [[b[0][1], b[0][0]], [b[1][1], b[1][0]]],
    c: [c[0], c[1]],
    root: publicSignals.root,
    nullifier: publicSignals.nullifier,
    y: publicSignals.y,
  };
}

// The production withdraw circuit, bound to this pool's bond context.
export async function proveBond({ secret, context, field }) {
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    { identitySecret: secret, address: BigInt(context) % field },
    join(RLN_DIR, "withdraw.wasm"),
    join(RLN_DIR, "withdraw_final.zkey")
  );
  const t = toSolidityTicket({ proof, publicSignals: {} });
  return abi.encode(["uint256[2]", "uint256[2][2]", "uint256[2]", "uint256"], [t.a, t.b, t.c, publicSignals[0]]);
}
