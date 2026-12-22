// Regenerates fixtures/tickets.json: real proofs for test/CreditPool.real.t.sol.
//   node fixtures/generate.mjs
// Groth16 proofs are randomized, so every run writes different, equally valid bytes. The secrets
// are the repo's public demo values and protect nothing.

import { writeFileSync } from "node:fs";
import { AbiCoder, keccak256, toUtf8Bytes } from "ethers";
import { FIELD } from "../../../packages/node/lib/rln-field.mjs";
import { cleanUp } from "../../../packages/node/lib/rln.mjs";
import { bondContext, claimSignal, identityCommitmentOf, noteLeaf, proveBond, proveTicket, refundSignal, termOf, toSolidityTicket } from "../lib/credit.mjs";

// Must match test/CreditPool.real.t.sol and test/CreditPoolBase.sol.
const chainId = 31337;
const pool = "0x0000000000000000000000000000000000C4ED17";
const OP_A = "0x00000000000000000000000000000000000A11CE";
const OP_B = "0x0000000000000000000000000000000000000B0B";
const USER = "0x0000000000000000000000000000000000005EED";
const secret = 111n;

const TICKET = "tuple(uint256[2] a, uint256[2][2] b, uint256[2] c, uint256 root, uint256 nullifier, uint256 y)";
const encode = (ticket) => AbiCoder.defaultAbiCoder().encode([TICKET], [toSolidityTicket(ticket)]);

const term = termOf({ chainId, pool });
const leaves = [noteLeaf(222n, 32), noteLeaf(secret, 8)];
const prove = (index, x) => proveTicket({ secret, tickets: 8, index, leaves, term, x });

const digestA = keccak256(toUtf8Bytes("fixture session A"));
const digestB = keccak256(toUtf8Bytes("fixture session B"));
const xA = claimSignal({ chainId, pool, operator: OP_A, digest: digestA });
const xB = claimSignal({ chainId, pool, operator: OP_B, digest: digestB });
const xR = refundSignal({ chainId, pool, recipient: USER });

const a = await prove(0, xA);
const b = await prove(0, xB);
const r = await prove(7, xR);
const context = bondContext({ chainId, pool, identityCommitment: identityCommitmentOf(secret), recipient: USER });

writeFileSync(new URL("./tickets.json", import.meta.url), JSON.stringify({
  term: term.toString(),
  root: a.publicSignals.root,
  digestA,
  digestB,
  claimSignalA: xA.toString(),
  refundSignal: xR.toString(),
  claimA: encode(a),
  claimB: encode(b),
  refund: encode(r),
  bondProof: await proveBond({ secret, context, field: FIELD }),
}, null, 2) + "\n");
cleanUp();
process.exit(0);
