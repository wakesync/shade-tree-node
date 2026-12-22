// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CreditPoolBase, StubTicketVerifier, StubBondVerifier} from "./CreditPoolBase.sol";
import {CreditPool, IOperatorRegistry} from "../contracts/CreditPool.sol";

contract Rejecter {}

contract Reenterer {
    CreditPool immutable pool;
    bool public reentered;

    constructor(CreditPool p) {
        pool = p;
    }

    receive() external payable {
        (bool ok,) = address(pool).call(abi.encodeCall(CreditPool.payout, (address(this))));
        if (ok) reentered = true;
    }
}

contract CreditPoolTest is CreditPoolBase {
    CreditPool pool;
    StubTicketVerifier tv;
    StubBondVerifier bv;
    uint256 constant S1 = 111;
    uint256 constant S2 = 222;
    bytes32 constant D1 = keccak256("session 1");
    bytes32 constant D2 = keccak256("session 2");

    function setUp() public {
        registry = _registry();
        tv = new StubTicketVerifier();
        bv = new StubBondVerifier();
        pool = _new(_config());
        vm.deal(address(this), 1000 ether);
        _deposit(pool, S1, 8);
    }

    function _new(CreditPool.Config memory c) internal returns (CreditPool) {
        return new CreditPool(tv, bv, IOperatorRegistry(address(registry)), c);
    }

    // ---- constructor ----

    function test_Constructor_RejectsUnsafeConfig() public {
        CreditPool.Config memory c = _config();
        c.price = 0;
        _expectBadConfig(c);
        c = _config();
        c.bondPerTicket = 2 * PRICE - 1;
        _expectBadConfig(c);
        c = _config();
        c.bondPerTicket = uint256(type(uint128).max) / 65535 + 1; // would not fit Note.bond
        _expectBadConfig(c);
        c = _config();
        c.claimDeadline = type(uint64).max; // CLAIM_DEADLINE + 1 would overflow
        _expectBadConfig(c);
        c = _config();
        c.refundDelay = 0;
        _expectBadConfig(c);
        c = _config();
        c.spendDeadline = uint64(block.timestamp);
        _expectBadConfig(c);
        c = _config();
        c.claimDeadline = c.spendDeadline + c.refundDelay - 1;
        _expectBadConfig(c);
        c = _config();
        c.tiers = new uint256[](0);
        _expectBadConfig(c);
        c = _config();
        c.tiers[1] = c.tiers[0];
        _expectBadConfig(c);
        c = _config();
        c.tiers[1] = 65536;
        _expectBadConfig(c);
    }

    function _expectBadConfig(CreditPool.Config memory c) internal {
        vm.expectRevert(CreditPool.BadConfig.selector);
        _new(c);
    }

    // ---- deposit ----

    function test_Deposit_AccountsForTicketsAndBond() public view {
        assertEq(pool.unsettledTickets(), 8);
        assertEq(pool.bondsHeld(), 8 * BOND);
        assertEq(pool.bondFor(32), 32 * BOND);
        assertTrue(pool.knownRoot(pool.currentRoot()));
        _solvent(pool);
    }

    function test_Deposit_RejectsWrongValueTierAndCommitment() public {
        uint256 idc = _idc(S2);
        uint256 cost = 8 * (PRICE + BOND);
        vm.expectRevert(CreditPool.BadValue.selector);
        pool.deposit{value: cost - 1}(idc, 8);
        vm.expectRevert(CreditPool.BadValue.selector);
        pool.deposit{value: cost + 1}(idc, 8);
        // Paying for 8 cannot buy 32.
        vm.expectRevert(CreditPool.BadValue.selector);
        pool.deposit{value: cost}(idc, 32);
        // Nor can 32 tickets be backed by the bond of 8.
        vm.expectRevert(CreditPool.BadValue.selector);
        pool.deposit{value: 32 * PRICE + 8 * BOND}(idc, 32);
        vm.expectRevert(CreditPool.BadTier.selector);
        pool.deposit{value: 9 * (PRICE + BOND)}(idc, 9);
        vm.expectRevert(CreditPool.BadCommitment.selector);
        pool.deposit{value: cost}(0, 8);
        vm.expectRevert(CreditPool.BadCommitment.selector);
        pool.deposit{value: cost}(F + 1, 8);
    }

    function test_Deposit_OneNotePerSecretForever() public {
        uint256 idc = _idc(S1);
        vm.expectRevert(CreditPool.NoteExists.selector);
        pool.deposit{value: 32 * (PRICE + BOND)}(idc, 32);
        _claim(pool, OP_A, S1, 0, D1);
        _claim(pool, OP_B, S1, 0, D2); // slashed
        vm.expectRevert(CreditPool.NoteExists.selector);
        pool.deposit{value: 8 * (PRICE + BOND)}(idc, 8);
    }

    function test_Deposit_ClosesAtSpendDeadline() public {
        uint256 idc = _idc(S2);
        vm.warp(pool.SPEND_DEADLINE());
        vm.expectRevert(CreditPool.DepositsClosed.selector);
        pool.deposit{value: 8 * (PRICE + BOND)}(idc, 8);
    }

    // ---- claim ----

    function test_Claim_CreditsTheNamedOperatorWhoeverSends() public {
        vm.prank(USER);
        assertEq(_claim(pool, OP_A, S1, 0, D1), PRICE);
        assertEq(pool.owed(OP_A), PRICE);
        pool.payout(OP_A);
        assertEq(OP_A.balance, PRICE);
        _solvent(pool);
    }

    function test_Claim_CannotBeRedirected() public {
        CreditPool.Ticket memory t = _ticket(pool, S1, 0, pool.claimSignal(OP_A, D1));
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.claimBatch(OP_B, _one(D1), _one(t));
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.claimBatch(OP_A, _one(D2), _one(t));
    }

    function test_Claim_SameTicketTwicePaysOnce() public {
        _claim(pool, OP_A, S1, 0, D1);
        assertEq(_claim(pool, OP_A, S1, 0, D1), 0);
        assertEq(pool.owed(OP_A), PRICE);
        assertEq(pool.bondsHeld(), 8 * BOND, "an exact repeat is not a double spend");
    }

    function test_Claim_OperatorMayClaimWhileUnbondingButNotAfterWithdrawing() public {
        vm.prank(OP_A);
        registry.initiateExit();
        assertFalse(registry.isStaked(OP_A));
        assertEq(_claim(pool, OP_A, S1, 0, D1), PRICE);

        vm.warp(block.timestamp + 1 days);
        vm.prank(OP_A);
        registry.withdraw(USER);
        CreditPool.Ticket[] memory ts = _one(_ticket(pool, S1, 1, pool.claimSignal(OP_A, D1)));
        bytes32[] memory ds = _one(D1);
        vm.expectRevert(CreditPool.NotOperator.selector);
        pool.claimBatch(OP_A, ds, ts);
    }

    function test_Claim_CopiedTicketCannotBlockABatch() public {
        bytes32[] memory ds = new bytes32[](3);
        CreditPool.Ticket[] memory ts = new CreditPool.Ticket[](3);
        for (uint256 i = 0; i < 3; i++) {
            ds[i] = keccak256(abi.encode(i));
            ts[i] = _ticket(pool, S1, i, pool.claimSignal(OP_A, ds[i]));
        }
        vm.prank(USER);
        pool.claimBatch(OP_A, _one(ds[1]), _one(ts[1])); // the front-runner
        assertEq(pool.claimBatch(OP_A, ds, ts), 2 * PRICE);
        assertEq(pool.owed(OP_A), 3 * PRICE);
        _solvent(pool);
    }

    function test_Claim_DuplicateInsideOneBatchPaysOnce() public {
        bytes32[] memory ds = new bytes32[](2);
        CreditPool.Ticket[] memory ts = new CreditPool.Ticket[](2);
        ds[0] = ds[1] = D1;
        ts[0] = ts[1] = _ticket(pool, S1, 0, pool.claimSignal(OP_A, D1));
        assertEq(pool.claimBatch(OP_A, ds, ts), PRICE);
    }

    function test_Claim_RequiresStakedOperatorKnownRootValidProofAndTime() public {
        bytes32[] memory ds = _one(D1);
        CreditPool.Ticket[] memory ts = _one(_ticket(pool, S1, 0, pool.claimSignal(USER, D1)));
        vm.expectRevert(CreditPool.NotOperator.selector);
        pool.claimBatch(USER, ds, ts);

        ts = _one(_ticket(pool, S1, 0, pool.claimSignal(OP_A, D1)));
        ts[0].y ^= 1;
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.claimBatch(OP_A, ds, ts);
        ts[0].y ^= 1;
        uint256 root = ts[0].root;
        ts[0].root = 1;
        vm.expectRevert(CreditPool.UnknownRoot.selector);
        pool.claimBatch(OP_A, ds, ts);
        ts[0].root = root;

        vm.expectRevert(CreditPool.BadBatch.selector);
        pool.claimBatch(OP_A, new bytes32[](0), new CreditPool.Ticket[](0));
        vm.expectRevert(CreditPool.BadBatch.selector);
        pool.claimBatch(OP_A, new bytes32[](2), ts);
        vm.expectRevert(CreditPool.BadBatch.selector);
        pool.claimBatch(OP_A, new bytes32[](33), new CreditPool.Ticket[](33));

        vm.warp(pool.CLAIM_DEADLINE() + 1);
        vm.expectRevert(CreditPool.ClaimsClosed.selector);
        pool.claimBatch(OP_A, ds, ts);
    }

    function test_Claim_OldRootStaysValid() public {
        CreditPool.Ticket memory t = _ticket(pool, S1, 0, pool.claimSignal(OP_A, D1));
        _deposit(pool, S2, 8);
        assertTrue(t.root != pool.currentRoot());
        assertEq(pool.claimBatch(OP_A, _one(D1), _one(t)), PRICE);
    }

    // ---- double spend ----

    function test_DoubleSpend_AcrossOperatorsPaysBothAndTakesOneTicketsBond() public {
        _claim(pool, OP_A, S1, 0, D1);
        uint256 burnedBefore = address(0).balance;
        assertEq(_claim(pool, OP_B, S1, 0, D2), PRICE);
        assertEq(pool.owed(OP_A), PRICE);
        assertEq(pool.owed(OP_B), PRICE);
        assertEq(address(0).balance - burnedBefore, BOND - PRICE);
        assertEq(pool.bondsHeld(), 7 * BOND);
        assertEq(pool.unsettledTickets(), 7);
        _solvent(pool);
    }

    /// The whole of a large note spent at two operators. With one fixed bond per note, the second
    /// operator was paid for one ticket out of 32 and the holder came out ahead.
    function test_DoubleSpend_EveryTicketOfANoteIsCompensated() public {
        _deposit(pool, S2, 32);
        uint256 burnedBefore = address(0).balance;
        assertEq(_claimMany(pool, OP_A, S2, 32), 32 * PRICE);
        assertEq(_claimMany(pool, OP_B, S2, 32), 32 * PRICE, "paid for all 32, not for one");
        assertEq(address(0).balance - burnedBefore, 32 * (BOND - PRICE));
        (uint256 bond, bool slashed) = _bondOf(pool, S2);
        assertEq(bond, 0);
        assertTrue(slashed);
        uint256 cost = 32 * (PRICE + BOND);
        assertTrue(cost > 2 * 32 * PRICE, "cost the holder more than the service was worth");
        assertEq(pool.bondsHeld(), 8 * BOND, "the other note is untouched");
        _solvent(pool);
    }

    function test_DoubleSpend_BondPaysOnlyOneExtraOperatorPerTicket() public {
        _claim(pool, OP_A, S1, 0, D1);
        _claim(pool, OP_B, S1, 0, D2);
        assertEq(_claim(pool, OP_B, S1, 0, keccak256("session 3")), 0);
        assertEq(pool.bondsHeld(), 7 * BOND, "a third share cannot eat the other tickets' bond");
        _solvent(pool);
    }

    function test_DoubleSpend_TheSameSecondShareIsPaidOnce() public {
        _claim(pool, OP_A, S1, 0, D1);
        assertEq(_claim(pool, OP_B, S1, 0, D2), PRICE);
        assertEq(_claim(pool, OP_B, S1, 0, D2), 0);
        assertEq(pool.owed(OP_B), PRICE);
        assertEq(pool.bondsHeld(), 7 * BOND);
    }

    function test_DoubleSpend_DoesNotTouchAnotherNote() public {
        _deposit(pool, S2, 8);
        _claim(pool, OP_A, S1, 0, D1);
        _claim(pool, OP_B, S1, 0, D2);
        (uint256 bond, bool slashed) = _bondOf(pool, S2);
        assertEq(bond, 8 * BOND);
        assertFalse(slashed);
        assertEq(_claim(pool, OP_A, S2, 0, D1), PRICE);
    }

    function test_DoubleSpend_ServedTicketsStayClaimableAfterSlash() public {
        _claim(pool, OP_A, S1, 0, D1);
        _claim(pool, OP_B, S1, 0, D2);
        assertEq(_claim(pool, OP_A, S1, 1, D1), PRICE);
        _solvent(pool);
    }

    // ---- refund ----

    function test_Refund_PaysAFreshAddressAfterTheDelay() public {
        address fresh = address(0xF4E54);
        _refund(pool, fresh, S1, 7);
        uint256 n = _nullifier(S1, 7);
        vm.expectRevert(CreditPool.NotRefundable.selector);
        pool.finalizeRefunds(_one(n));
        vm.warp(block.timestamp + REFUND_DELAY);
        pool.finalizeRefunds(_one(n));
        pool.finalizeRefunds(_one(n)); // skipped
        assertEq(pool.owed(fresh), PRICE);
        pool.payout(fresh);
        assertEq(fresh.balance, PRICE);
        _solvent(pool);
    }

    /// Somebody finalizes one refund first, and an operator's claim beats another.
    function test_Refund_FrontRunnerCannotBlockAFinalizeBatch() public {
        uint256[] memory ns = new uint256[](3);
        for (uint256 i = 0; i < 3; i++) {
            _refund(pool, USER, S1, i);
            ns[i] = _nullifier(S1, i);
        }
        vm.warp(block.timestamp + REFUND_DELAY);
        vm.prank(OP_B);
        pool.finalizeRefunds(_one(ns[0]));
        _claim(pool, OP_A, S1, 1, D1);
        pool.finalizeRefunds(ns);
        assertEq(pool.owed(USER), 2 * PRICE);
        assertEq(pool.owed(OP_A), PRICE);
        assertEq(pool.unsettledTickets(), 5);
        _solvent(pool);
    }

    function test_Refund_FinalizeRejectsUnknownEmptyAndOversizedBatches() public {
        vm.expectRevert(CreditPool.NotRefundable.selector);
        pool.finalizeRefunds(_one(uint256(12345)));
        vm.expectRevert(CreditPool.BadBatch.selector);
        pool.finalizeRefunds(new uint256[](0));
        vm.expectRevert(CreditPool.BadBatch.selector);
        pool.finalizeRefunds(new uint256[](33));
    }

    function test_Refund_OfASpentTicketLosesToTheOperatorAndForfeitsTheBond() public {
        _refund(pool, USER, S1, 0);
        assertEq(_claim(pool, OP_A, S1, 0, D1), PRICE);
        (, bool slashed) = _bondOf(pool, S1);
        assertTrue(slashed);
        vm.warp(block.timestamp + REFUND_DELAY);
        pool.finalizeRefunds(_one(_nullifier(S1, 0))); // skipped
        assertEq(pool.owed(USER), 0);
        _solvent(pool);
    }

    /// A refund filed on a double-spent ticket must not use up the second operator's compensation.
    function test_Refund_DecoyDoesNotCostTheSecondOperator() public {
        _refund(pool, USER, S1, 0);
        assertEq(_claim(pool, OP_A, S1, 0, D1), PRICE);
        assertEq(_claim(pool, OP_B, S1, 0, D2), PRICE);
        assertEq(pool.bondsHeld(), 7 * BOND);
        _solvent(pool);
    }

    function test_Refund_LateClaimAfterFinalizeIsPaidFromTheBond() public {
        _refund(pool, USER, S1, 0);
        vm.warp(block.timestamp + REFUND_DELAY);
        pool.finalizeRefunds(_one(_nullifier(S1, 0)));
        assertEq(_claim(pool, OP_A, S1, 0, D1), PRICE);
        assertEq(pool.bondsHeld(), 7 * BOND);
        _solvent(pool);
    }

    function test_Refund_OfAClaimedTicketIsSkipped() public {
        _claim(pool, OP_A, S1, 0, D1);
        _refund(pool, USER, S1, 0);
        vm.warp(block.timestamp + REFUND_DELAY);
        pool.finalizeRefunds(_one(_nullifier(S1, 0)));
        assertEq(pool.owed(USER), 0);
        assertEq(pool.bondsHeld(), 8 * BOND);
    }

    function test_Refund_CannotBeRedirected() public {
        CreditPool.Ticket[] memory ts = _one(_ticket(pool, S1, 0, pool.refundSignal(USER)));
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.requestRefunds(OP_B, ts);
        vm.expectRevert(CreditPool.BadRecipient.selector);
        pool.requestRefunds(address(0), ts);
    }

    function test_Refund_NeverUnlocksWhileAClaimIsPossibleInsideTheDelay() public {
        vm.warp(pool.CLAIM_DEADLINE() - 1);
        _refund(pool, USER, S1, 0);
        uint256[] memory ns = _one(_nullifier(S1, 0));
        vm.warp(pool.CLAIM_DEADLINE());
        vm.expectRevert(CreditPool.NotRefundable.selector);
        pool.finalizeRefunds(ns);
        vm.warp(pool.CLAIM_DEADLINE() + 1);
        pool.finalizeRefunds(ns);
        assertEq(pool.owed(USER), PRICE);
    }

    function test_Refund_StillWorksLongAfterTheTerm() public {
        vm.warp(pool.CLAIM_DEADLINE() + 365 days);
        _refund(pool, USER, S1, 3);
        pool.finalizeRefunds(_one(_nullifier(S1, 3)));
        assertEq(pool.owed(USER), PRICE);
    }

    // ---- bond ----

    function _bondProof(uint256 secret, uint256 tickets, address to) internal view returns (bytes memory) {
        uint256 leaf = _leaf(secret, tickets);
        return abi.encode(leaf, tickets, pool.bondContext(_idc(secret), to));
    }

    function _leaf(uint256 secret, uint256 tickets) internal pure returns (uint256) {
        return _hash2(_idc(secret), tickets);
    }

    function test_Bond_ReleasedOnceAfterTheClaimDeadline() public {
        bytes memory proof = _bondProof(S1, 8, USER);
        uint256 idc = _idc(S1);
        vm.warp(pool.CLAIM_DEADLINE());
        vm.expectRevert(CreditPool.ClaimsOpen.selector);
        pool.releaseBond(idc, USER, proof);
        vm.warp(pool.CLAIM_DEADLINE() + 1);
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.releaseBond(idc, OP_B, proof);
        pool.releaseBond(idc, USER, proof);
        assertEq(pool.owed(USER), 8 * BOND);
        vm.expectRevert(CreditPool.NoBond.selector);
        pool.releaseBond(idc, USER, proof);
        _solvent(pool);
    }

    function test_Bond_RestOfASlashedNoteIsBurnedNeverReleased() public {
        _claim(pool, OP_A, S1, 0, D1);
        _claim(pool, OP_B, S1, 0, D2);
        bytes memory proof = _bondProof(S1, 8, USER);
        uint256 idc = _idc(S1);
        vm.warp(pool.CLAIM_DEADLINE());
        vm.expectRevert(CreditPool.ClaimsOpen.selector);
        pool.burnForfeited(idc);
        assertEq(_claim(pool, OP_A, S1, 1, D1), PRICE);
        assertEq(_claim(pool, OP_B, S1, 1, D2), PRICE, "still there for the last second share");

        vm.warp(pool.CLAIM_DEADLINE() + 1);
        vm.expectRevert(CreditPool.NoteForfeited.selector);
        pool.releaseBond(idc, USER, proof);
        uint256 burnedBefore = address(0).balance;
        vm.prank(USER);
        pool.burnForfeited(idc);
        assertEq(address(0).balance - burnedBefore, 6 * BOND);
        assertEq(pool.bondsHeld(), 0);
        _solvent(pool);
        vm.expectRevert(CreditPool.NoBond.selector);
        pool.burnForfeited(idc);
        vm.expectRevert(CreditPool.NoteForfeited.selector);
        pool.releaseBond(idc, USER, proof);
    }

    function test_Bond_ADishonestRefundAloneForfeitsTheNote() public {
        _refund(pool, USER, S1, 0);
        _claim(pool, OP_A, S1, 0, D1);
        bytes memory proof = _bondProof(S1, 8, USER);
        uint256 idc = _idc(S1);
        vm.warp(pool.CLAIM_DEADLINE() + 1);
        vm.expectRevert(CreditPool.NoteForfeited.selector);
        pool.releaseBond(idc, USER, proof);
        pool.burnForfeited(idc);
        assertEq(pool.bondsHeld(), 0);
        _solvent(pool);
    }

    function test_Bond_AnHonestNoteCannotBeBurned() public {
        uint256 idc = _idc(S1);
        vm.warp(pool.CLAIM_DEADLINE() + 1);
        vm.expectRevert(CreditPool.NotForfeited.selector);
        pool.burnForfeited(idc);
    }

    // ---- payout ----

    function test_Payout_RejectingAccountKeepsItsCredit() public {
        address r = address(new Rejecter());
        _refund(pool, r, S1, 0);
        vm.warp(block.timestamp + REFUND_DELAY);
        pool.finalizeRefunds(_one(_nullifier(S1, 0)));
        vm.expectRevert(CreditPool.TransferFailed.selector);
        pool.payout(r);
        assertEq(pool.owed(r), PRICE);
    }

    function test_Payout_ReentryPaysOnce() public {
        Reenterer r = new Reenterer(pool);
        _refund(pool, address(r), S1, 0);
        vm.warp(block.timestamp + REFUND_DELAY);
        pool.finalizeRefunds(_one(_nullifier(S1, 0)));
        pool.payout(address(r));
        assertFalse(r.reentered());
        assertEq(address(r).balance, PRICE);
        _solvent(pool);
    }

    // ---- fuzz ----

    function testFuzz_ConflictAlwaysRecoversTheSecret(uint256 seed, bytes32 d1, bytes32 d2) public {
        uint256 secret = uint256(keccak256(abi.encode(seed))) % F;
        if (secret == S1 || secret == 0 || d1 == d2) return;
        _deposit(pool, secret, 32);
        _claim(pool, OP_A, secret, 31, d1);
        assertEq(_claim(pool, OP_A, secret, 31, d2), PRICE);
        (uint256 bond, bool slashed) = _bondOf(pool, secret);
        assertTrue(slashed, "the recovered secret named the note");
        assertEq(bond, 31 * BOND);
    }
}
