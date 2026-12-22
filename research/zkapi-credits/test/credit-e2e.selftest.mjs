// Credits end to end on a throwaway anvil: deposit, anonymous spend at two nodes, batch claim,
// cross-node double spend, honest and dishonest refund, bond release. Real contracts, real
// verifiers, real proofs. Needs anvil and forge on PATH, else SKIPs.
//   node research/zkapi-credits/test/credit-e2e.selftest.mjs

import { spawn, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import net from "node:net";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { FIELD } from "../../../packages/node/lib/rln-field.mjs";
import { cleanUp, newGroup } from "../../../packages/node/lib/rln.mjs";
import { unavailable } from "../../../test/foundry-prerequisite.mjs";
import { makeCreditAdmission, seenNullifiers } from "../lib/admission.mjs";
import { bondContext, identityCommitmentOf, proveBond, proveTicket, refundSignal, termOf, ticketNullifier, toSolidityTicket } from "../lib/credit.mjs";
import { makeCreditLedger, settle } from "../lib/ledger.mjs";
import { poseidon2 } from "poseidon-lite";
import { makeChecks, spend } from "./harness.mjs";

const { ok, failures } = makeChecks();
const HERE = fileURLToPath(new URL("..", import.meta.url));
const MNEMONIC = "test test test test test test test test test test test junk"; // anvil's public default
const PRICE = ethers.parseEther("0.001");
const BOND = ethers.parseEther("0.003"); // per ticket
const DAY = 86400;

const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer().once("error", reject);
  s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

const artifact = (file, name) => JSON.parse(readFileSync(`${HERE}out/${file}.sol/${name}.json`, "utf8"));

async function deploy(signer, [file, name = file], args = [], libraries = {}) {
  const art = artifact(file, name);
  let code = art.bytecode.object;
  for (const libs of Object.values(art.bytecode.linkReferences ?? {})) {
    for (const [lib, refs] of Object.entries(libs)) {
      for (const { start } of refs) code = code.slice(0, 2 + start * 2) + libraries[lib].slice(2).toLowerCase() + code.slice(42 + start * 2);
    }
  }
  const c = await new ethers.ContractFactory(art.abi, code, signer).deploy(...args);
  return c.waitForDeployment();
}

async function run(url) {
  const provider = new ethers.JsonRpcProvider(url, 31337, { staticNetwork: true, cacheTimeout: -1 });
  const wallet = (i) => new ethers.NonceManager(ethers.HDNodeWallet.fromPhrase(MNEMONIC, "", `m/44'/60'/0'/0/${i}`).connect(provider));
  const [deployer, opA, opB, payer] = [0, 1, 2, 3].map(wallet);
  const mined = async (tx) => (await tx).wait();
  const chainTime = async () => (await provider.getBlock("latest")).timestamp;
  const jump = async (seconds) => { await provider.send("evm_increaseTime", [seconds]); await provider.send("evm_mine", []); };

  // ---- deploy ----
  const addressOf = (c) => c.getAddress();
  const libraries = { PoseidonT2: await addressOf(await deploy(deployer, ["PoseidonT2"])), PoseidonT3: await addressOf(await deploy(deployer, ["PoseidonT3"])) };
  const verifier = await deploy(deployer, ["RlnGroth16Verifier", "Groth16Verifier"]);
  const withdrawVerifier = await deploy(deployer, ["WithdrawGroth16Verifier"]);
  const bondVerifier = await deploy(deployer, ["WithdrawVerifier"], [await addressOf(withdrawVerifier)], libraries);
  const registry = await deploy(deployer, ["GatewayRegistry"], [PRICE, DAY, DAY, ethers.ZeroAddress]);
  for (const op of [opA, opB]) await mined(registry.connect(op).register({ value: PRICE }));
  const start = await chainTime();
  const spendDeadline = start + 30 * DAY;
  const pool = await deploy(deployer, ["CreditPool"], [
    await addressOf(verifier), await addressOf(bondVerifier), await addressOf(registry),
    { price: PRICE, bondPerTicket: BOND, spendDeadline, claimDeadline: start + 37 * DAY, refundDelay: 2 * DAY, tiers: [8, 32] },
  ], libraries);
  const poolAddress = await addressOf(pool);
  const base = { chainId: 31337, pool: poolAddress, spendDeadline };
  const term = termOf(base);
  ok((await pool.TERM()) === term, "JavaScript and the deployed pool agree on the term");

  // ---- deposits; the tree is rebuilt from events only ----
  const notes = [{ secret: 1001n, tickets: 8 }, { secret: 1002n, tickets: 8 }, { secret: 1003n, tickets: 32 }];
  for (const n of notes) {
    await mined(pool.connect(payer).deposit(identityCommitmentOf(n.secret), n.tickets, { value: BigInt(n.tickets) * (PRICE + BOND) }));
  }
  const events = await pool.queryFilter(pool.filters.Deposited());
  const leaves = events.map((e) => poseidon2([e.args.identityCommitment, e.args.tickets]));
  const roots = new Set(events.map((e) => e.args.root.toString()));
  ok(newGroup(leaves).root === (await pool.currentRoot()), "the tree rebuilt from Deposited events has the pool's root");

  // ---- two nodes, each with its own ledger ----
  const makeNode = async (signer, letter) => {
    const config = { ...base, operator: await signer.getAddress(), onion: letter.repeat(56) + ".onion" };
    const ledger = makeCreditLedger();
    let onChain = new Set();
    const sync = async () => { onChain = await seenNullifiers({ pool, chainId: base.chainId }); };
    return { config, ledger, signer, sync, ...makeCreditAdmission({ config, roots: () => roots, seen: () => onChain, ledger }) };
  };
  const A = await makeNode(opA, "a");
  const B = await makeNode(opB, "b");
  const soon = () => Math.floor(Date.now() / 1000) + 120;
  const spendAt = async (node, note, index) => node.admit(await spend({ config: node.config, note, index, leaves, expires: soon() }));
  const settleAt = (node) => settle({ ledger: node.ledger, pool: pool.connect(node.signer), operator: node.config.operator });
  const noteOf = (note) => pool.notes(identityCommitmentOf(note.secret));
  const solvent = async () => (await provider.getBalance(poolAddress)) === (await pool.unsettledTickets()) * PRICE + (await pool.bondsHeld()) + (await pool.totalOwed());

  const [n1, n2, n3] = notes;
  const admitted = [await spendAt(A, n1, 0), await spendAt(A, n1, 1), await spendAt(A, n2, 0), await spendAt(A, n3, 0)];
  ok(admitted.every((r) => r.ok), "node A admits four tickets from three notes");
  const crossed = await spendAt(B, n1, 0);
  ok(crossed.ok, "node B cannot see that A already took ticket 0: the double spend is served");
  ok(crossed.nullifier === admitted[0].nullifier, "both nodes hold the same nullifier, which is what a shared tally would catch");

  // ---- a dishonest refund of a spent ticket, before A has claimed it ----
  const fresh = ethers.Wallet.createRandom().address;
  const refundTicket = async (note, index) => toSolidityTicket(await proveTicket({ ...note, index, leaves, term, x: refundSignal({ ...base, recipient: fresh }) }));
  await mined(pool.connect(payer).requestRefunds(fresh, [await refundTicket(n3, 0)]));

  // ---- settlement ----
  const poison = structuredClone(A.ledger.pending()[0]);
  poison.ticket.publicSignals.nullifier = "12345";
  A.ledger.accept({ ticket: poison.ticket, digest: poison.digest, at: 0 });
  const paidA = await settleAt(A);
  ok(paidA.settled === 4 && paidA.transactions === 1 && paidA.rejected.length === 1 && paidA.rejected[0].reason === "BadProof", "A settles its four tickets in one transaction; an unclaimable one is isolated, not blocking");
  ok(A.ledger.pending().length === 0, "the unclaimable ticket is rejected for good, not retried");
  ok((await pool.owed(A.config.operator)) === 4n * PRICE, "A is owed four tickets, including the one its holder tried to refund");
  ok((await noteOf(n3)).slashed, "the dishonest refund forfeits that note's bond");
  await settleAt(B);
  ok((await pool.owed(B.config.operator)) === PRICE, "B is paid for the double-spent ticket from the bond");
  const cheated = await noteOf(n1);
  ok(cheated.slashed && cheated.bond === 7n * BOND, "the double spender loses one ticket's bond now and cannot take back the rest");
  const untouched = await noteOf(n2);
  ok(!untouched.slashed && untouched.bond === 8n * BOND, "the honest note is untouched");
  ok((await settleAt(A)).settled === 0 && (await solvent()), "settling again pays nothing and the pool is exactly solvent");

  const slashes = await pool.queryFilter(pool.filters.NoteSlashed());
  ok(slashes.length === 2 && slashes.some((e) => e.args.secret === n1.secret), "NoteSlashed publishes the recovered secrets");
  for (const e of slashes) {
    const { tickets } = await pool.notes(e.args.identityCommitment);
    A.revokeNote({ secret: e.args.secret.toString(), tickets: Number(tickets) });
  }
  ok((await spendAt(A, n1, 5)).reason === "credit-revoked", "A refuses the slashed note's remaining tickets");
  await B.sync();
  ok((await spendAt(B, n1, 5)).reason === "credit-already-on-chain", "so does B, which only read the chain");
  ok((await spendAt(B, n2, 0)).reason === "credit-already-on-chain", "B refuses a ticket that A has already claimed");

  // ---- what a claim shows ----
  const claims = await pool.queryFilter(pool.filters.TicketClaimed());
  const honest = claims.find((e) => e.args.nullifier === ticketNullifier(n2.secret, term, 0));
  const tx = await provider.getTransaction(honest.transactionHash);
  const word = (v) => ethers.toBeHex(v, 32).slice(2);
  const naming = [identityCommitmentOf(n2.secret), leaves[1], n2.secret].map(word);
  const seen = tx.data + (await tx.wait()).logs.map((l) => l.data + l.topics.join("")).join("");
  ok(!naming.some((w) => seen.includes(w)), "claim calldata and logs contain neither the note's commitment, its leaf nor its secret");
  ok(!seen.includes(Buffer.from(A.config.onion.slice(0, 32)).toString("hex")), "nor the node's onion");

  // ---- gas of a full batch from one note ----
  const batchNote = { secret: 1004n, tickets: 32 };
  const receipt = await mined(pool.connect(payer).deposit(identityCommitmentOf(batchNote.secret), 32, { value: 32n * (PRICE + BOND) }));
  leaves.push(poseidon2([identityCommitmentOf(batchNote.secret), 32n]));
  roots.add((await pool.currentRoot()).toString());
  for (let i = 0; i < 32; i++) if (!(await spendAt(B, batchNote, i)).ok) ok(false, `batch ticket ${i} refused`);
  const paidB = await settleAt(B);
  const last = (await pool.queryFilter(pool.filters.TicketClaimed())).at(-1);
  const { gasUsed } = await provider.getTransactionReceipt(last.transactionHash);
  ok(paidB.settled === 32 && paidB.transactions === 1 && gasUsed < 16_777_216n, `32 tickets settle in one transaction under the 2^24 gas cap: ${gasUsed} gas, ${gasUsed / 32n} per ticket (deposit ${receipt.gasUsed})`);

  // ---- the same 32 tickets spent again at the other node, which has not looked at the chain ----
  const owedBefore = await pool.owed(A.config.operator);
  let resold = 0;
  for (let i = 0; i < 32; i++) if ((await spendAt(A, batchNote, i)).ok) resold++;
  const second = await settleAt(A);
  const secondGas = (await provider.getTransactionReceipt((await pool.queryFilter(pool.filters.NoteSlashed())).at(-1).transactionHash)).gasUsed;
  ok(resold === 32 && (await pool.owed(A.config.operator)) - owedBefore === 32n * PRICE, "a whole note spent twice: the second operator is paid for all 32 tickets");
  ok(second.transactions === 1 && secondGas < 16_777_216n, `32 conflicts settle in one transaction under the gas cap: ${secondGas} gas`);
  ok((await noteOf(batchNote)).bond === 0n && (await solvent()), "that note's whole bond is used and the pool is exactly solvent");

  // ---- honest refund, payouts, bond release ----
  await mined(pool.connect(payer).requestRefunds(fresh, [await refundTicket(n2, 6), await refundTicket(n2, 7)]));
  const refunded = [6, 7].map((i) => ticketNullifier(n2.secret, term, i));
  const early = await pool.finalizeRefunds.staticCall(refunded).then(() => "accepted", (e) => e.revert?.name);
  ok(early === "NotRefundable", "a refund cannot be finalized inside the claim window");
  await A.sync();
  ok((await spendAt(A, n2, 6)).reason === "credit-already-on-chain", "a ticket with a pending refund buys nothing");
  await jump(2 * DAY);
  await mined(pool.finalizeRefunds(refunded));
  await B.sync();
  ok((await spendAt(B, n2, 7)).reason === "credit-already-on-chain", "nor does a ticket whose refund was paid, at a node that never saw it");
  ok((await spendAt(B, n2, 5)).ok, "control: an unspent ticket of the same note is still admitted");
  await mined(pool.connect(deployer).payout(fresh));
  ok((await provider.getBalance(fresh)) === 2n * PRICE, "two unspent tickets reach a fresh address that never held gas");

  await jump(36 * DAY);
  const idc = identityCommitmentOf(n2.secret);
  const proof = await proveBond({ secret: n2.secret, context: bondContext({ ...base, identityCommitment: idc, recipient: fresh }), field: FIELD });
  await mined(pool.releaseBond(idc, fresh, proof));
  ok((await pool.owed(fresh)) === 8n * BOND, "the honest note's bond is released after the claim deadline");
  await mined(pool.burnForfeited(identityCommitmentOf(n1.secret)));
  ok((await noteOf(n1)).bond === 0n, "anyone can burn what the double spender had left");
  for (const node of [A, B]) await mined(pool.payout(node.config.operator));
  ok(await solvent(), "the pool is exactly solvent at the end");
  provider.destroy();
}

async function main() {
  console.log("credits end to end on anvil:");
  if (["anvil", "forge"].some((bin) => spawnSync(bin, ["--version"]).status !== 0)) return unavailable("anvil/forge not on PATH");
  const build = spawnSync("forge", ["build"], { cwd: HERE, encoding: "utf8", timeout: 300000 });
  if (build.status !== 0) return ok(false, `forge build failed:\n${build.stderr}`);
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const anvil = spawn("anvil", ["--port", String(port), "--silent"], { stdio: "ignore" });
  try {
    let up = false;
    for (let i = 0; i < 100 && !up; i++) {
      up = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' }).then((r) => r.ok, () => false);
      if (!up) await new Promise((r) => setTimeout(r, 100));
    }
    if (!up) return ok(false, "anvil did not come up");
    await run(url);
  } finally {
    anvil.kill();
  }
}

let outcome;
try {
  outcome = await main();
} catch (e) {
  ok(false, `threw: ${e.stack}`);
} finally {
  cleanUp();
}
if (outcome !== "skipped") console.log(failures() ? `FAIL: ${failures()} credit e2e check(s)` : "PASS: credits end to end");
process.exit(failures() ? 1 : 0);
