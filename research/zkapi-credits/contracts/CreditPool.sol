// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// CreditPool: RESEARCH PROTOTYPE for issue #441 Track B. Unaudited. Not deployed, not wired into
// any node. The design and its limits are in docs/design/ZKAPI-CREDIT-ADMISSION.md.
//
// A note is a deposit of N fixed-price tickets plus a bond for each. Ticket i of a note is the RLN
// statement the repo already proves (circuits/rln) with messageId = i and an external nullifier
// fixed for the life of this pool instead of one per epoch:
//
//   leaf      = Poseidon2(Poseidon1(secret), N)     derived HERE from the identity commitment
//   nullifier = Poseidon1(a1), a1 = Poseidon3(secret, TERM, i), i < N     one per ticket
//   y         = secret + a1 * x                     x names who gets paid, and for what
//
// The circuit proves "some note in the tree owns this ticket" without saying which. The pool pays
// each nullifier at most once. Two proofs of one ticket with different x are two points on one
// line: the pool solves for the secret, pays the second operator out of that ticket's bond, and
// forfeits the rest of the note's bond.
//
//   deposit         N * (PRICE + BOND_PER_TICKET), once
//   claimBatch      a node operator redeems tickets that name it
//   requestRefunds  the holder redeems unspent tickets to an address of their choice, after a
//                   delay in which an operator's claim on the same ticket wins
//   releaseBond     after CLAIM_DEADLINE, with a proof of the note's secret, if never slashed
//   burnForfeited   after CLAIM_DEADLINE, anyone burns what is left of a slashed note's bond
//
// Neither a claim nor a refund says which deposit it came from. releaseBond does, on purpose: it
// names the note and says nothing about how many of its tickets were used.

import {PoseidonT2} from "shadenet/PoseidonT2.sol";
import {PoseidonT3} from "shadenet/PoseidonT3.sol";
import {IWithdrawVerifier} from "shadenet/StakedReputationSet.sol";

/// contracts/RlnGroth16Verifier.sol. Signals: [y, root, nullifier, x, externalNullifier]. It
/// returns false for any signal >= the scalar field, which is what stops n + p aliasing n.
interface ITicketVerifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[5] calldata signals
    ) external view returns (bool);
}

/// contracts/GatewayRegistry.sol.
interface IOperatorRegistry {
    function stakes(address operator) external view returns (uint256 bond, uint64 index, uint64 exitInitiatedAt);
}

contract CreditPool {
    struct Config {
        uint256 price; // wei per ticket
        uint256 bondPerTicket; // wei per ticket, on top of the price
        uint64 spendDeadline; // nodes stop accepting tickets; deposits stop
        uint64 claimDeadline; // operators stop claiming; bonds unlock
        uint64 refundDelay; // how long a claim can still beat a refund
        uint256[] tiers; // allowed N, ascending
    }

    struct Ticket {
        uint256[2] a;
        uint256[2][2] b;
        uint256[2] c;
        uint256 root;
        uint256 nullifier;
        uint256 y;
    }

    struct Note {
        uint32 tickets; // N; 0 = no such note
        uint128 bond; // what is left: BOND_PER_TICKET less per conflicting ticket
        bool slashed; // the holder can never take the rest back
    }

    enum State {
        None,
        Claimed,
        RefundPending,
        Refunded
    }

    struct Spend {
        uint256 x; // the share is kept so a second one exposes the secret
        uint256 y;
        address recipient; // refunds only
        uint64 unlockAt; // refunds only
        State state;
        bool bondTaken; // this ticket's share of the bond is gone; it pays one conflict, once
    }

    uint256 public constant FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant TREE_DEPTH = 20;
    uint256 public constant GROUP_ID = 1; // the JS and Rust trees derive the zero leaf from this
    /// LessThan(16) in the circuit is unsound above this (packages/node/lib/rln.mjs MAX_LIMIT).
    uint256 public constant MAX_TICKETS = 65535;
    /// Keeps a full batch under the 2^24 per-transaction gas cap (EIP-7825).
    uint256 public constant MAX_BATCH = 32;

    ITicketVerifier public immutable VERIFIER;
    IWithdrawVerifier public immutable BOND_VERIFIER;
    IOperatorRegistry public immutable REGISTRY;
    uint256 public immutable PRICE;
    uint256 public immutable BOND_PER_TICKET;
    uint64 public immutable SPEND_DEADLINE;
    uint64 public immutable CLAIM_DEADLINE;
    uint64 public immutable REFUND_DELAY;
    /// The external nullifier of every ticket. It hashes this chain and this address, so a ticket
    /// never shares a line with a staked epoch proof (Poseidon2(epoch, 1)) or with another pool.
    uint256 public immutable TERM;

    mapping(uint256 => bool) public allowedTier;
    mapping(uint256 => Note) public notes; // identity commitment => note
    mapping(uint256 => Spend) public spends; // nullifier => spend
    mapping(uint256 => bool) public knownRoot;
    mapping(address => uint256) public owed;

    uint256 public currentRoot;
    uint256 public nextIndex;
    uint256[TREE_DEPTH] private _zeroes;
    uint256[TREE_DEPTH] private _frontier;

    // The balance is always unsettledTickets * PRICE + bondsHeld + totalOwed (plus forced ETH).
    // Checked subtraction on the first keeps even a broken verifier out of the other two.
    uint256 public unsettledTickets;
    uint256 public bondsHeld;
    uint256 public totalOwed;

    event Deposited(uint256 indexed identityCommitment, uint256 tickets, uint256 index, uint256 root);
    event TicketClaimed(uint256 indexed nullifier, address indexed operator);
    event TicketSkipped(uint256 indexed nullifier);
    event RefundRequested(uint256 indexed nullifier, address indexed recipient, uint64 unlockAt);
    event RefundFinalized(uint256 indexed nullifier, address indexed recipient);
    /// Once per conflict, so a note can appear many times. Carries the secret because it is already
    /// public at this point, and nodes need it to refuse the note's remaining tickets.
    event NoteSlashed(uint256 indexed identityCommitment, uint256 secret, uint256 compensation, uint256 burned);
    event BondReleased(uint256 indexed identityCommitment, address indexed recipient);
    event ForfeitBurned(uint256 indexed identityCommitment, uint256 amount);
    event PaidOut(address indexed account, uint256 amount);

    error BadConfig();
    error BadTier();
    error BadValue();
    error BadCommitment();
    error NoteExists();
    error DepositsClosed();
    error ClaimsClosed();
    error ClaimsOpen();
    error BadBatch();
    error NotOperator();
    error UnknownRoot();
    error BadProof();
    error BadRecipient();
    error NotRefundable();
    error NoBond();
    error NoteForfeited();
    error NotForfeited();
    error NothingOwed();
    error TransferFailed();
    error TreeFull();

    constructor(
        ITicketVerifier verifier,
        IWithdrawVerifier bondVerifier,
        IOperatorRegistry registry,
        Config memory cfg
    ) {
        if (cfg.price == 0 || cfg.tiers.length == 0) revert BadConfig();
        // A conflict pays the second operator one PRICE out of the ticket's bond and burns the rest.
        // Below 2 * PRICE a holder who is also an operator could slash himself at little cost. This
        // is a floor, not a recommendation: see section 4 of the design for how to choose it.
        if (cfg.bondPerTicket / 2 < cfg.price || cfg.bondPerTicket > type(uint128).max / MAX_TICKETS) {
            revert BadConfig();
        }
        // An operator must be able to answer a refund of a ticket accepted at the last moment.
        if (cfg.refundDelay == 0 || cfg.spendDeadline <= block.timestamp) revert BadConfig();
        if (cfg.claimDeadline < uint256(cfg.spendDeadline) + cfg.refundDelay) revert BadConfig();
        if (cfg.claimDeadline == type(uint64).max) revert BadConfig(); // requestRefunds adds 1
        uint256 previous = 0;
        for (uint256 i = 0; i < cfg.tiers.length; i++) {
            uint256 tier = cfg.tiers[i];
            if (tier <= previous || tier > MAX_TICKETS) revert BadConfig();
            allowedTier[tier] = true;
            previous = tier;
        }

        VERIFIER = verifier;
        BOND_VERIFIER = bondVerifier;
        REGISTRY = registry;
        PRICE = cfg.price;
        BOND_PER_TICKET = cfg.bondPerTicket;
        SPEND_DEADLINE = cfg.spendDeadline;
        CLAIM_DEADLINE = cfg.claimDeadline;
        REFUND_DELAY = cfg.refundDelay;
        TERM = uint256(keccak256(abi.encode("SHADENET_CREDIT_TERM_V1", block.chainid, address(this)))) >> 8;

        uint256 zero = uint256(keccak256(abi.encodePacked(GROUP_ID))) >> 8;
        for (uint256 i = 0; i < TREE_DEPTH; i++) {
            _zeroes[i] = zero;
            _frontier[i] = zero;
            zero = PoseidonT3.hash([zero, zero]);
        }
        currentRoot = zero; // the empty tree is not a known root: nothing can be proven in it
    }

    // ---- deposit ----------------------------------------------------------------------------

    /// The bond grows with the note. A fixed one would be worth burning for a large enough note,
    /// because every one of its tickets can be spent twice.
    function bondFor(uint256 tickets) public view returns (uint256) {
        return tickets * BOND_PER_TICKET;
    }

    /// The leaf is derived from the identity commitment and the tier PAID FOR. Taking a finished
    /// leaf would let a depositor pay for 8 tickets and insert a leaf that proves 65535.
    function deposit(uint256 identityCommitment, uint256 tickets) external payable {
        if (block.timestamp >= SPEND_DEADLINE) revert DepositsClosed();
        if (!allowedTier[tickets]) revert BadTier();
        uint256 bond = bondFor(tickets);
        if (msg.value != tickets * PRICE + bond) revert BadValue();
        if (identityCommitment == 0 || identityCommitment >= FIELD) revert BadCommitment();
        // Never again, even after a slash or at another tier: two notes with one secret share
        // their nullifiers, so the second one's tickets could not all be redeemed.
        if (notes[identityCommitment].tickets != 0) revert NoteExists();

        notes[identityCommitment] = Note({tickets: uint32(tickets), bond: uint128(bond), slashed: false});
        unsettledTickets += tickets;
        bondsHeld += bond;
        uint256 index = nextIndex;
        uint256 root = _append(PoseidonT3.hash([identityCommitment, tickets]));
        emit Deposited(identityCommitment, tickets, index, root);
    }

    /// Append-only. A slashed note's leaf stays: operators must still be able to claim what they
    /// served, and nodes refuse the rest by nullifier once NoteSlashed publishes the secret.
    function _append(uint256 leaf) private returns (uint256 node) {
        uint256 index = nextIndex++;
        if (index >= 1 << TREE_DEPTH) revert TreeFull();
        node = leaf;
        for (uint256 level = 0; level < TREE_DEPTH; level++) {
            if (index & 1 == 0) {
                _frontier[level] = node;
                node = PoseidonT3.hash([node, _zeroes[level]]);
            } else {
                node = PoseidonT3.hash([_frontier[level], node]);
            }
            index >>= 1;
        }
        currentRoot = node;
        knownRoot[node] = true;
    }

    // ---- signals ----------------------------------------------------------------------------

    /// `digest` covers the session the ticket bought (onion, class, nonce, book, expiry). It holds
    /// a 128-bit nonce, so publishing it does not publish the onion (ADR 0002).
    function claimSignal(address operator, bytes32 digest) public view returns (uint256) {
        return uint256(
            keccak256(abi.encode("SHADENET_CREDIT_CLAIM_V1", block.chainid, address(this), operator, digest))
        ) >> 8;
    }

    function refundSignal(address recipient) public view returns (uint256) {
        return
            uint256(keccak256(abi.encode("SHADENET_CREDIT_REFUND_V1", block.chainid, address(this), recipient))) >> 8;
    }

    function bondContext(uint256 identityCommitment, address recipient) public view returns (bytes32) {
        return keccak256(
            abi.encode("SHADENET_CREDIT_BOND_V1", block.chainid, address(this), identityCommitment, recipient)
        );
    }

    // ---- claim ------------------------------------------------------------------------------

    /// Anyone may submit; only `operator` is credited, because x names it. A ticket that is
    /// already settled with the same share is SKIPPED, not reverted: otherwise anyone could copy
    /// one ticket out of a pending batch, land it first and make the whole batch fail.
    function claimBatch(address operator, bytes32[] calldata digests, Ticket[] calldata tickets)
        external
        returns (uint256 credited)
    {
        if (block.timestamp > CLAIM_DEADLINE) revert ClaimsClosed();
        if (tickets.length == 0 || tickets.length > MAX_BATCH || tickets.length != digests.length) revert BadBatch();
        // Claims pay without delay, so they are for bonded operators. Everyone else has refunds. An
        // operator that is leaving is still bonded and slashable, and is owed for what it served, so
        // this reads the bond and not isStaked(), which turns false when the exit starts.
        (uint256 stake,,) = REGISTRY.stakes(operator);
        if (stake == 0) revert NotOperator();
        for (uint256 i = 0; i < tickets.length; i++) {
            credited += _claim(operator, claimSignal(operator, digests[i]), tickets[i]);
        }
        owed[operator] += credited;
        totalOwed += credited;
    }

    function _claim(address operator, uint256 x, Ticket calldata t) private returns (uint256) {
        Spend storage s = spends[t.nullifier];
        State state = s.state;
        if (state != State.None && s.x == x) {
            emit TicketSkipped(t.nullifier);
            return 0;
        }
        _verify(t, x);

        if (state == State.None) {
            s.x = x;
            s.y = t.y;
            s.state = State.Claimed;
            unsettledTickets -= 1;
            emit TicketClaimed(t.nullifier, operator);
            return PRICE;
        }

        // Second share of one ticket: the holder spent it twice.
        uint256 secret = _recover(s.x, s.y, x, t.y);
        if (state == State.RefundPending) {
            // The refund was dishonest and has not been paid. The operator takes its place, and the
            // note is forfeit. The ticket's bond is NOT used up here: if it were, a holder could
            // file refunds as decoys and leave the second operator he cheated with nothing.
            s.x = x;
            s.y = t.y;
            s.recipient = address(0);
            s.unlockAt = 0;
            s.state = State.Claimed;
            unsettledTickets -= 1;
            emit TicketClaimed(t.nullifier, operator);
            _forfeit(secret);
            return PRICE;
        }
        emit TicketSkipped(t.nullifier);
        // One conflict per ticket. This also stops the same second share being paid again.
        if (s.bondTaken) return 0;
        s.bondTaken = true;
        return _slash(secret);
    }

    function _verify(Ticket calldata t, uint256 x) private view {
        // Every past root counts. The tree only grows, so an old root proves nothing false.
        if (!knownRoot[t.root]) revert UnknownRoot();
        if (!VERIFIER.verifyProof(t.a, t.b, t.c, [t.y, t.root, t.nullifier, x, TERM])) revert BadProof();
    }

    /// secret from y = secret + a1 * x at two points.
    function _recover(uint256 x0, uint256 y0, uint256 x1, uint256 y1) private view returns (uint256) {
        uint256 numerator = addmod(mulmod(y0, x1, FIELD), FIELD - mulmod(y1, x0, FIELD), FIELD);
        return mulmod(numerator, _inverse(addmod(x1, FIELD - x0, FIELD)), FIELD);
    }

    function _inverse(uint256 value) private view returns (uint256) {
        (bool ok, bytes memory out) =
            address(5).staticcall(abi.encode(uint256(32), uint256(32), uint256(32), value, FIELD - 2, FIELD));
        require(ok && out.length == 32, "modexp");
        return abi.decode(out, (uint256));
    }

    /// Take one ticket's bond: PRICE to the operator, the rest burned. What the note has left stays
    /// here for the operators of its other tickets until CLAIM_DEADLINE, and is then burned.
    function _slash(uint256 secret) private returns (uint256) {
        uint256 identityCommitment = PoseidonT2.hash([secret]);
        Note storage n = notes[identityCommitment];
        // Always enough for a sound verifier: N tickets, one conflict each. Checked for a broken one.
        if (n.bond < BOND_PER_TICKET) return 0;
        n.slashed = true;
        n.bond -= uint128(BOND_PER_TICKET);
        bondsHeld -= BOND_PER_TICKET;
        uint256 burned = BOND_PER_TICKET - PRICE;
        emit NoteSlashed(identityCommitment, secret, PRICE, burned);
        _burn(burned);
        return PRICE;
    }

    function _forfeit(uint256 secret) private {
        uint256 identityCommitment = PoseidonT2.hash([secret]);
        Note storage n = notes[identityCommitment];
        if (n.tickets == 0) return;
        n.slashed = true;
        emit NoteSlashed(identityCommitment, secret, 0, 0);
    }

    function _burn(uint256 amount) private {
        (bool ok,) = address(0).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    // ---- refund -----------------------------------------------------------------------------

    /// Spend unspent tickets to `recipient`. NEVER for a ticket that was ever sent to a node: the
    /// node's claim would beat the refund and take the bond. Settled tickets are skipped, so a
    /// claim landing first cannot make the batch revert.
    function requestRefunds(address recipient, Ticket[] calldata tickets) external {
        if (recipient == address(0) || recipient == address(this)) revert BadRecipient();
        if (tickets.length == 0 || tickets.length > MAX_BATCH) revert BadBatch();
        uint256 x = refundSignal(recipient);
        uint256 unlock = block.timestamp + REFUND_DELAY;
        // No claim can arrive after the deadline, so there is nothing left to wait for.
        if (unlock > CLAIM_DEADLINE) unlock = block.timestamp > CLAIM_DEADLINE ? block.timestamp : CLAIM_DEADLINE + 1;
        for (uint256 i = 0; i < tickets.length; i++) {
            Ticket calldata t = tickets[i];
            Spend storage s = spends[t.nullifier];
            if (s.state != State.None) {
                emit TicketSkipped(t.nullifier);
                continue;
            }
            _verify(t, x);
            s.x = x;
            s.y = t.y;
            s.recipient = recipient;
            s.unlockAt = uint64(unlock);
            s.state = State.RefundPending;
            emit RefundRequested(t.nullifier, recipient, uint64(unlock));
        }
    }

    /// Anyone may finalize, so a refund somebody else finalized first, or that lost to a claim, is
    /// skipped. One that was never requested or is still locked is the caller's mistake: revert.
    function finalizeRefunds(uint256[] calldata nullifiers) external {
        if (nullifiers.length == 0 || nullifiers.length > MAX_BATCH) revert BadBatch();
        for (uint256 i = 0; i < nullifiers.length; i++) {
            Spend storage s = spends[nullifiers[i]];
            if (s.state == State.Refunded || s.state == State.Claimed) {
                emit TicketSkipped(nullifiers[i]);
                continue;
            }
            if (s.state != State.RefundPending || block.timestamp < s.unlockAt) revert NotRefundable();
            s.state = State.Refunded;
            unsettledTickets -= 1;
            owed[s.recipient] += PRICE;
            totalOwed += PRICE;
            emit RefundFinalized(nullifiers[i], s.recipient);
        }
    }

    // ---- bond and payout --------------------------------------------------------------------

    function releaseBond(uint256 identityCommitment, address recipient, bytes calldata proof) external {
        if (block.timestamp <= CLAIM_DEADLINE) revert ClaimsOpen();
        if (recipient == address(0) || recipient == address(this)) revert BadRecipient();
        Note storage n = notes[identityCommitment];
        if (n.slashed) revert NoteForfeited();
        uint256 bond = n.bond;
        if (bond == 0) revert NoBond();
        uint256 leaf = PoseidonT3.hash([identityCommitment, uint256(n.tickets)]);
        if (!BOND_VERIFIER.verify(leaf, n.tickets, bondContext(identityCommitment, recipient), proof)) {
            revert BadProof();
        }
        n.bond = 0;
        bondsHeld -= bond;
        owed[recipient] += bond;
        totalOwed += bond;
        emit BondReleased(identityCommitment, recipient);
    }

    /// Burn what a slashed note has left. Only once no operator can claim against it any more.
    function burnForfeited(uint256 identityCommitment) external {
        if (block.timestamp <= CLAIM_DEADLINE) revert ClaimsOpen();
        Note storage n = notes[identityCommitment];
        if (!n.slashed) revert NotForfeited();
        uint256 bond = n.bond;
        if (bond == 0) revert NoBond();
        n.bond = 0;
        bondsHeld -= bond;
        emit ForfeitBurned(identityCommitment, bond);
        _burn(bond);
    }

    /// Anyone may push `account` its balance, so a fresh refund address needs no gas of its own.
    function payout(address account) external {
        uint256 amount = owed[account];
        if (amount == 0) revert NothingOwed();
        owed[account] = 0;
        totalOwed -= amount;
        emit PaidOut(account, amount);
        (bool ok,) = account.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }
}
