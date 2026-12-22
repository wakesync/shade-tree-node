# Anonymous-credit admission

- **Status:** design plus an isolated prototype in
  [`research/zkapi-credits/`](../../research/zkapi-credits/README.md). Nothing here is wired into a
  node, a client or a deployment. Unaudited.
- **Last updated:** 2026-12-22.
- **Tracking:** [#441](https://github.com/dmarzzz/shade-tree-node/issues/441) Track B;
  [ROADMAP](../ROADMAP.md) sections 4 and 7.

A member deposits ETH once, spends it anonymously one session at a time, and takes back what is
left. This is a fourth way in, beside `invited`, `staked` and `paid`. Staked admission does not
change.

## 1. The decision to review first

**The prototype does not verify zkAPI v2 proofs.** It implements the same product (deposit once,
spend unlinkably, withdraw the rest) with the RLN circuit this repository already ships. The
envelope names its proof scheme, so zkAPI v2 can be added as a second one.

zkAPI v2 as published cannot do what Track B asks of the settlement layer. The contract never sees
a spend. One server holds the nullifier set, signs every next balance and is paid the difference
when a note closes. So "a gateway redeems the credits it accepted" has no v2 equivalent: with
several operators, someone must run that server and pay them from its own records.

| | `rln-ticket-v1` (prototype) | `zkapi-v2` (upstream) |
|---|---|---|
| Unit | N fixed-price tickets | private balance, variable charge |
| Who can take a spend | any staked operator | the one server holding the signing key |
| Double spend | refused locally, punished on chain | refused online by that server |
| Parallel spends from one note | yes | no, each needs the last one's signed state |
| Client state | secret and next index | secret, balance, signature, crash-safe journal |
| Payment to operators | per ticket, by contract | one treasury, at note close |
| Chain cost to settle | grows with tickets | one close per note |
| What closing reveals | the note's bond only | that note's total spend |
| Circuit | 5,820 constraints | 23,507 constraints (request) |
| Trusted setup | PSE ceremony, already adopted | none finished; development keys only |

Upstream state was read at `main` `75e6aee` (2026-12-14). Since the issue was written, the
concession-exit fix has merged and run on Sepolia staging with a development setup. Its directory for
ceremony keys still says it holds none.

**The price of this choice is gas.** A claim costs about 294,000 gas per ticket (section 7), so a
ticket must be worth clearly more than that. At 1 gwei it is about 0.0003 ETH. A ticket that buys one
90-second book is probably too small a unit on mainnet. If volume matters more than avoiding a
central server, `zkapi-v2` with the voucher design in the issue is the better fit.

## 2. The ticket

A note is a leaf in the pool's own tree. Ticket `i` is the existing RLN statement with `messageId = i`
and one external nullifier for the whole life of the pool:

```text
leaf      = Poseidon2(Poseidon1(secret), N)
TERM      = keccak(abi("SHADENET_CREDIT_TERM_V1", chainId, pool)) >> 8
a1        = Poseidon3(secret, TERM, i)          i < N, checked in the circuit
nullifier = Poseidon1(a1)
y         = secret + a1 * x
```

- `N` and `i` are private. A ticket shows neither its note nor how many are left.
- `x` commits to who is paid. Two uses with different `x` reveal `secret`.
- `TERM` contains the pool address. An epoch proof uses `Poseidon2(epoch, 1)`, so the two never share
  a line, and a ticket and an epoch proof cannot be combined to recover a secret.
- **Every note needs its own fresh random secret.** Never reuse a staked RLN `identitySecret`, or the
  secret of another note or pool. The line separation above does not help once either side is slashed:
  a slash publishes the secret itself. A slashed note would then let anyone slash the member's stake,
  and a slashed stake would let anyone spend the note. The pool cannot detect reuse, so the wallet
  must generate the secret itself and never accept one from the user.

## 3. Wire format

A credit envelope is a v4 session initialization ([ADR 0011](../adr/0011-session-tickets.md)) with one
more object. What it buys is an ordinary ticket book, spent as today.

```json
{
  "v": 4,
  "credit": {
    "v": 1,
    "scheme": "rln-ticket-v1",
    "chainId": 1,
    "pool": "0x...",
    "operator": "0x...",
    "expires": 1798000000
  },
  "session": { "v": 1, "class": "research-v2", "gateway": "....onion", "nonce": "...", "ticketCommitments": [], "ticketBookDigest": "..." },
  "artifact": "rln-ae43614cd02ebe95",
  "proof": { "snarkProof": { "proof": {}, "publicSignals": {} } }
}
```

```text
digest = keccak("shade-tree:credit:v1\n" gateway "\n" class "\n" nonce "\n" ticketBookDigest "\n" expires)
x      = keccak(abi("SHADENET_CREDIT_CLAIM_V1", chainId, pool, operator, digest)) >> 8
```

**Versioning.** `v` stays 4 because the change is additive. `credit.v` versions the object and
`credit.scheme` names the proof system; unknown values are refused. An older node ignores `credit`,
treats the envelope as a staked session and refuses it with `stale-external-nullifier`. It fails
closed, but the ticket has then been shown to a node, so clients must only send to nodes that
advertise credits.

**Advertising.** Use a new signed capability key, `credit: { v, scheme, chainId, pool }`. Do **not** add
`"credit"` to `caps.admits`: existing clients drop unknown values inside known keys, rebuild different
bytes and reject the signature. Unknown top-level keys are preserved. Both behaviours were checked
against `canonicalCapsForBytes`.

### Order of checks

1. Envelope and credit versions, scheme, pool, chain, operator.
2. Session grammar, then this node's onion.
3. Spend deadline and expiry, at most 300 seconds ahead.
4. Canonical public signals, `TERM`, and `x` recomputed from the envelope.
5. Known root, revoked notes, nullifiers already seen on chain (section 8), artifact id.
6. The proof can be cashed: canonical affine coordinates, G2 point in the subgroup.
7. Groth16. Then steps 3 and 5 again for time, revocation and chain state, because the pairing takes
   time. The same clock reading goes into the ledger.
8. A synchronous, fsynced ledger write. Service starts only after it.

Step 6 is new for ShadeNet. snarkjs accepts some encodings that the EVM precompiles refuse. For staked
admission that is harmless; here each one would be free service.

### Replay and double spend

| Event | Result |
|---|---|
| Same ticket, same `x` | replay: the same purchase, not a second sale |
| Same ticket, different `x`, same node | `credit-double-spend`; both proofs are kept |
| Same ticket, different node | both may serve; the pool settles it (section 4) |
| Ticket already claimed or refunded on chain | `credit-already-on-chain`, at any node that follows the pool |
| Captured envelope sent to another node | refused: operator and onion are bound |
| Node restart | the ledger is replayed; a corrupt record stops the start |

## 4. Contract and settlement

[`CreditPool.sol`](../../research/zkapi-credits/contracts/CreditPool.sol) has no owner, no pause and no
upgrade. Price, bond, tiers and deadlines are fixed at deployment, so a new price needs a new pool.

```text
deposit ──► spend off chain ──► claimBatch ──► payout            operator
   │
   ├──────► unspent ticket ──► requestRefunds ──(delay)──► finalizeRefunds ──► payout
   └──────► after CLAIM_DEADLINE ──► releaseBond ──► payout      member, never slashed
                                └──► burnForfeited               anyone, slashed notes
```

- **Deposit** `N * (PRICE + BOND_PER_TICKET)`. The contract derives the leaf from the identity commitment and the
  `N` that was paid for, so nobody can pay for 8 and insert 65,535.
- **Claim.** A bonded operator redeems up to 32 tickets per transaction. The proof hides the note;
  calldata carries a nullifier, a root and a digest. The digest covers a 128-bit nonce, so it does not
  let anyone test for an onion ([ADR 0002](../adr/0002-onion-never-on-chain.md)).
- **Leaving operators.** The pool reads the operator's bond in `GatewayRegistry.stakes`, not
  `isStaked()`, which turns false when an exit starts. An operator can therefore claim during its whole
  unbonding period. After `withdraw`, or after a governance slash, it cannot, so it must claim first.
- **Conflict.** A second share of a settled ticket takes that ticket's `BOND_PER_TICKET`: one `PRICE` to
  the second operator, the rest burned. Each ticket pays this once. The note is marked slashed, and what
  is left of its bond stays for the operators of its other tickets.
- **Refund.** The member proves an unspent ticket to any address. For `REFUND_DELAY` an operator's
  claim on that ticket wins and forfeits the note's bond. Anyone may finalize; refunds that are already
  settled are skipped, so a front-runner cannot make a batch fail.
- **Bond.** Returned after the claim deadline, with the existing withdraw circuit. This step names the
  note, but not how much it used. A slashed note's holder can never take it: after the deadline anyone
  can call `burnForfeited`.

**Accounting invariant**, checked after every call in a 4,096-call invariant run, which also checks that
every wei deposited is held, paid out or burned:

```text
balance   == unsettledTickets * PRICE + bondsHeld + totalOwed
bondsHeld == sum over notes of (N - conflicting tickets) * BOND_PER_TICKET, until released or burned
```

### Choosing the bond

The bond must grow with the note. With one fixed bond, a holder of 32 tickets could spend all of them at
two operators, lose the bond once, and leave the second operator paid for one ticket out of 32.

Write `P` for `PRICE` and `B` for `BOND_PER_TICKET`. Suppose every ticket is spent at `K` honest
operators. Per ticket:

| Attacker | Pays | Gets back | Service received | Ahead when |
|---|---|---|---|---|
| Holder only | `P + B` | 0 | `K * P` | `K > 1 + B / P` |
| Holder who also runs a bonded operator and lands both claims first | `P + B` | `2 * P` | `K * P` | `K > B / P - 1` |

The constructor enforces only `B >= 2 * P`, which makes slashing yourself cost money. **At that floor the
second attacker breaks even at one honest operator and gains at two.** The bond should be at least
`(M + 1) * PRICE`, where `M` is the number of operators that accept the pool, or the fleet must share
nullifiers (section 8). The tests use `B = 3 * P` as an example, not as a recommendation. The cost is
locked capital: at `B = 3 * P` a member locks three times what they can spend.

### Attacks and what stops them

| Attack | Outcome |
|---|---|
| Spend one ticket at two operators | First is paid from the ticket, second gets one `PRICE` from that ticket's bond, the rest of it burns |
| Spend every ticket of a note at two operators | The same for each ticket: both operators are paid in full, unless a thief gets there first (below) |
| Spend one ticket at three or more | **Only one extra operator is made whole.** The others served for free |
| Spend, then refund | A claim in the delay takes the ticket and forfeits the note's bond |
| Refund, then spend | Refused by any node that follows the pool. One that does not is paid from the bond, once |
| Redirect or copy a claim or refund | `x` names the payee, so the proof fails or pays the same payee |
| Copy one ticket out of a pending batch | It is skipped; the rest of the batch still pays |
| Slash yourself for profit | `BOND_PER_TICKET >= 2 * PRICE`, so at least half of each is burned. See the table above for the case with free service |
| Take back the bond after a slash | `releaseBond` refuses a slashed note for ever |
| Front-run a slash | **Not prevented by the contract.** See below |
| Pass `nullifier + p` to be paid twice | The verifier refuses non-canonical signals |
| Underpay | Exact `msg.value`; one price per pool |
| Block payouts with a reverting address | Payouts are pulled per account |
| Flood a node with bad proofs | Cheap checks come first, but a flood of well-formed invalid proofs still costs pairings, as today |
| Operator claims without serving | **Not prevented.** The member loses one ticket and should drop that node |

Two consequences need care:

- **A sent ticket is committed to that operator.** If the node refuses or disappears, retrying the
  ticket elsewhere is a double spend. The client must burn a new ticket. It can refund the old one
  safely only after `CLAIM_DEADLINE`, if it was never claimed.
- **Slashing publishes the secret.** Anyone can then prove that note's remaining tickets, and link its
  past ones. Nodes must refuse them on `NoteSlashed`, and operators should claim any they hold from
  that note at once, before a thief does.

Operators must claim before `CLAIM_DEADLINE`; after it, unclaimed tickets become refundable.

### Front-running a slash

A claim that conflicts with a settled ticket leaks the note's secret **while it is still pending**: the
first share is in the pool's storage and the second is in the mempool. Anyone watching can solve for the
secret before the claim is mined. Two pending claims for one ticket leak it too. With the secret, a thief
who runs a bonded operator can prove any ticket of that note and:

1. **Take the compensation**, with a second share of the same ticket that names the thief.
2. **Take tickets that were served but not claimed yet.** The real operator's claim then becomes the
   conflict and is still paid from that ticket's bond, unless the thief takes that slot as well.
3. **Take tickets that were never spent.** Only the cheating holder loses these.

The thief cannot touch another note, a settled payment or the forfeited bond, and cannot redirect a claim.
The worst case for an honest operator is no payment for the tickets of that one note it had not settled.
The holder can do all this without watching anything, since they know the secret from the start.

What an operator should do:

- **Send claims through a private RPC or straight to a block builder**, at least when the ticket is
  already settled on chain with another share. This hides the secret until inclusion, if the builder is
  honest. It does nothing afterwards, because the slash itself publishes the secret.
- **Claim often.** Only unsettled tickets are exposed. This pulls against batching for privacy (section 5).
- **On a conflict, claim everything pending in the same transaction.** An operator cannot tell which of its
  tickets share a note until the secret is known, so it should not pick.

The prototype's `settle()` does not choose an RPC; that is up to the runner of the contract it is given.

Two contract changes were considered and not made:

| Change | Helps | Costs |
|---|---|---|
| Commit to a claim, reveal it later | A copied secret is useless without an earlier commitment, so tickets already committed are safe | Two transactions, a longer claim path, more gas on the largest cost, and a rule for commitments that are never revealed. A holder can still commit in advance |
| Burn the note's unsettled tickets on a slash | A thief gains nothing from them | Honest operators lose what they served and had not claimed. The pool would have to derive all N nullifiers, too much gas for a large tier |

Commit-reveal is the better candidate if theft is seen in practice.

## 5. Privacy

| Observer | Sees |
|---|---|
| Chain | depositor, tier and time; every claim with operator and time; refund and bond addresses |
| Serving node | one ticket and its session, not the note or tier |
| Two nodes together | nothing that links two honest tickets |
| Anyone, after a slash | every ticket that note used |

The crowd is the notes in this pool, and it starts at zero. It is separate from the staked set, since
a node can tell the two kinds of envelope apart.

Client rules:

- Rebuild the tree from `Deposited` events. Asking a server for a path names the note.
- Prove against the newest confirmed root. An old root narrows the crowd to earlier deposits.
- Do not spend right after depositing.
- Refund to a fresh address, not the depositor's. A batch of refunds links those tickets to each
  other and shows how many were left.
- Release the bond to a different address than the refunds, or the refunds point at the note.

Operators should batch claims on a schedule, so that claim times do not reveal session times.

## 6. Credits or stake

| | Staked RLN | Credits |
|---|---|---|
| Best for | steady use, no spending | occasional or bursty use |
| Cost to the member | locked capital, returned | paid per session |
| Limit | N proofs per epoch, for ever | N tickets in total |
| Brake on abuse | rate cap and slashing | price; a rich member can burst all N |
| Operator revenue | none | per ticket |
| Node must keep | two epochs of nullifiers | every accepted proof until it is claimed |
| Losing node state | reopens a short window | loses money |
| Public record of use | none | per-operator claim counts, no member |

A node may accept either or both. The missing rate cap matters most to operators who care about their
IP's reputation; they can stay stake-only.

**Grove attribution.** Credits fit the rules in
[GROVE-ONCHAIN-ACTIVITY.md](../GROVE-ONCHAIN-ACTIVITY.md) as a new class, never added to staked or paid
membership. `Deposited` counts notes, not people, and `TicketClaimed` counts settled tickets, not
sessions served. Both are plain finalized events, so no registrar signature is needed. The six-hour
delay and minimum cohort of five should apply. Per-operator figures should stay out of the feed, even
though the chain has them. This needs a schema change and a privacy review.

## 7. Measurements

On the shared build host (AMD EPYC-Rome, under load), snarkjs, 10 runs, medians:

| Step | Value |
|---|---|
| Prove a ticket | 455 ms |
| Verify a ticket | 17 ms |
| Check it can be cashed | 7 ms |
| Proof and signals as JSON | about 1.05 kB |
| Deposit, one sample | 883,412 gas |
| Claim 32 tickets | 9,408,491 gas, 294,015 each |
| Claim 32 tickets that all conflict | 8,623,631 gas |

Not measured: a laptop, a phone, the Rust prover, latency over Tor, or zkAPI v2 on the same machine.

## 8. Before this could ship

The prototype stops at admission and settlement. It does not open books, and it has no wallet.

1. **Decide the scheme** (section 1) and what one ticket buys.
2. **Never open a second book for a replay.** The ledger reports `replay`; the node must return the
   existing book or refuse. `makeSessionBooks` forgets closed books, so calling `open` again would sell
   one ticket several times before it expires.
3. Check book capacity before writing the ledger, or a full node takes a ticket and gives nothing.
4. Pin the class each pool sells. The prototype accepts any class the node knows.
5. Chain watcher. It feeds admission two views, and they need opposite depths:
   - **Roots only from confirmed blocks.** A reorged deposit is an unpaid session.
   - **Seen nullifiers from the chain head.** Admission refuses every nullifier in `TicketClaimed`,
     `RefundRequested` and `RefundFinalized`, and all those of a note in `NoteSlashed`. Because
     `NoteSlashed` fires once per conflicting ticket, indexers must deduplicate `NoteSlashed` events
     by `identityCommitment` before expanding a note's `N` ticket nullifiers. Without this a
     holder could refund every ticket on day 2 and spend them all at one honest node on day 3. The
     prototype requires the set (`seen`) and builds it with `seenNullifiers`, which reads every event
     each time. A real watcher must follow new blocks, and **stop admitting credits when it falls
     behind**, because a stale set fails open.

   A refund requested just after a spend is not in the set yet. The refund delay covers that case: the
   node must claim within `REFUND_DELAY`.
6. Share credit nullifiers through the fleet tally. This narrows, but does not close, the
   multi-operator double spend. The chain view above only shows tickets that were already claimed.
7. Port admission to the Rust node, with vectors shared by both languages.
8. Client wallet: a fresh random secret per note (section 2), a durable next-index counter written **before** a ticket is sent, refunds, and expiry
   reminders. Reusing an index by accident forfeits the whole note's bond.
9. External review of the contract and of reusing the RLN keys for this statement.

### Open questions

- One pool for the fleet, or one per operator? One pool keeps one crowd; this contract supports it.
- Is a burned bond acceptable for an honest wallet bug? It now grows with the note.
- How much locked bond per ticket will members accept, and so how many operators can one pool serve?
- Should proof aggregation be explored to bring down the claim cost?
