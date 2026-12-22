# Anonymous-credit prototype

Research code for [#441](https://github.com/dmarzzz/shade-tree-node/issues/441) Track B. Unaudited, not
deployed, and not imported by any node or client. The design, its limits and the reason it does not
use zkAPI v2 proofs are in
[`docs/design/ZKAPI-CREDIT-ADMISSION.md`](../../docs/design/ZKAPI-CREDIT-ADMISSION.md).

| Path | What it is |
|---|---|
| `contracts/CreditPool.sol` | Deposit, batch claim, refund, per-ticket slash, bond release or burn |
| `lib/credit.mjs` | Encodings shared with the contract, and the prover |
| `lib/admission.mjs` | Node-side checks for one ticket, and the nullifiers already seen on chain |
| `lib/ledger.mjs` | Durable record of accepted tickets, and batch settlement |
| `fixtures/generate.mjs` | Regenerates the real proofs used by `CreditPool.real.t.sol` |

The circuit, keys, verifiers, Poseidon libraries and `GatewayRegistry` are the repository's own.

```bash
npm ci                                                            # at the repository root
(cd research/zkapi-credits && forge test)
node research/zkapi-credits/test/credit-admission.selftest.mjs
node research/zkapi-credits/test/credit-e2e.selftest.mjs          # needs anvil and forge
```

`npm test` discovers both selftests. The root `forge test` does not run this directory's Foundry
suite, because it is a separate project; run it as above.
