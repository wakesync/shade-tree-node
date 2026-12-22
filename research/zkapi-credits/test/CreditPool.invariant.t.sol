// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Random deposits, claims, conflicting claims, refunds, bond releases, forfeit burns and time jumps
// over a small set of notes. After every call: the pool is exactly solvent, no ticket is paid from
// the ticket money twice, each note's bond is its unconflicted tickets, and every wei that came in
// is held, paid out or burned. Each claim must also pay exactly what the ticket's state says.

import {FuzzSelector} from "shadenet-test/FuzzHelpers.sol";
import {CreditPoolBase, StubTicketVerifier, StubBondVerifier} from "./CreditPoolBase.sol";
import {CreditPool, IOperatorRegistry} from "../contracts/CreditPool.sol";

contract CreditPoolHandler is CreditPoolBase {
    CreditPool public pool;
    uint256 public deposited;
    uint256 public conflicts;
    uint256 immutable burnedBefore = address(0).balance;
    mapping(uint256 => uint256) conflictsOf; // secret => tickets whose bond was taken
    uint256 public settledClaims;
    uint256 public finalizedRefunds;

    constructor() {
        registry = _registry();
        pool = new CreditPool(
            new StubTicketVerifier(), new StubBondVerifier(), IOperatorRegistry(address(registry)), _config()
        );
        vm.deal(address(this), 1000 ether);
        _add(1);
        _add(2);
    }

    function _add(uint256 secret) internal {
        _deposit(pool, secret, 8);
        deposited += 8 * (PRICE + BOND);
    }

    function _known(uint256 seed) internal view returns (uint256 secret) {
        secret = 1 + seed % 6;
        (uint32 n,,) = pool.notes(_idc(secret));
        if (n == 0) secret = 1;
    }

    function deposit(uint256 seed) external {
        uint256 secret = 1 + seed % 6;
        (uint32 n,,) = pool.notes(_idc(secret));
        if (n == 0 && block.timestamp < pool.SPEND_DEADLINE()) _add(secret);
    }

    function claim(uint256 seed, uint256 index, bool opB, uint8 digest) external {
        if (block.timestamp > pool.CLAIM_DEADLINE()) return;
        uint256 secret = _known(seed);
        _claimAndCheck(secret, index % 8, opB ? OP_B : OP_A, bytes32(uint256(digest % 2)));
    }

    /// What the ticket's state says a claim must do, worked out before the claim.
    function _expected(uint256 n, uint256 x) internal view returns (bool unsettled, bool conflict, bool refunding) {
        (uint256 x0,,,, CreditPool.State state, bool taken) = pool.spends(n);
        refunding = state == CreditPool.State.RefundPending;
        unsettled = refunding || state == CreditPool.State.None;
        conflict = !unsettled && x0 != x && !taken;
    }

    function _claimAndCheck(uint256 secret, uint256 index, address op, bytes32 d) internal {
        (bool unsettled, bool conflict, bool refunding) =
            _expected(_nullifier(secret, index), pool.claimSignal(op, d));
        uint256 bonds = pool.bondsHeld();
        uint256 paid = _claim(pool, op, secret, index, d);
        assertEq(paid, unsettled || conflict ? PRICE : 0, "first claim and first conflict pay, nothing else");
        assertEq(bonds - pool.bondsHeld(), conflict ? BOND : 0, "only a conflict takes a bond, one ticket's worth");
        if (unsettled) settledClaims++;
        if (conflict) {
            conflicts++;
            conflictsOf[secret]++;
        }
        if (conflict || refunding) {
            (, bool slashed) = _bondOf(pool, secret);
            assertTrue(slashed, "a second share always forfeits the note");
        }
    }

    function refund(uint256 seed, uint256 index) external {
        _refund(pool, USER, _known(seed), index % 8);
    }

    function finalize(uint256 seed, uint256 index) external {
        uint256 n = _nullifier(_known(seed), index % 8);
        (,,, uint64 unlockAt, CreditPool.State state,) = pool.spends(n);
        if (state == CreditPool.State.None) return;
        if (state == CreditPool.State.RefundPending && block.timestamp < unlockAt) return;
        uint256 before = pool.unsettledTickets();
        pool.finalizeRefunds(_one(n)); // skips one that is already settled
        if (state == CreditPool.State.RefundPending) finalizedRefunds++;
        else assertEq(pool.unsettledTickets(), before, "a settled ticket is only skipped");
    }

    function release(uint256 seed) external {
        uint256 idc = _idc(_known(seed));
        (uint32 n, uint128 bond, bool slashed) = pool.notes(idc);
        if (bond == 0) return;
        bool allowed = !slashed && block.timestamp > pool.CLAIM_DEADLINE();
        bytes memory proof = abi.encode(_hash2(idc, n), uint256(n), pool.bondContext(idc, USER));
        try pool.releaseBond(idc, USER, proof) {
            assertTrue(allowed, "released a forfeited or locked bond");
        } catch {
            assertFalse(allowed, "an honest bond must be releasable");
        }
    }

    function burn(uint256 seed) external {
        uint256 idc = _idc(_known(seed));
        (, uint128 bond, bool slashed) = pool.notes(idc);
        if (bond == 0) return;
        bool allowed = slashed && block.timestamp > pool.CLAIM_DEADLINE();
        try pool.burnForfeited(idc) {
            assertTrue(allowed, "burned an honest or still claimable bond");
        } catch {
            assertFalse(allowed, "a forfeited bond must be burnable");
        }
    }

    function payout(uint256 who) external {
        address a = who % 3 == 0 ? OP_A : who % 3 == 1 ? OP_B : USER;
        if (pool.owed(a) != 0) pool.payout(a);
    }

    function warp(uint256 by) external {
        vm.warp(block.timestamp + by % 5 days);
    }

    function check() external view {
        _solvent(pool);
        uint256 tickets = pool.nextIndex() * 8;
        assertEq(pool.unsettledTickets() + settledClaims + finalizedRefunds, tickets, "one settlement per ticket");
        uint256 out = OP_A.balance + OP_B.balance + USER.balance + address(0).balance - burnedBefore;
        assertEq(out + address(pool).balance, deposited, "every wei is held, paid out or burned");
        uint256 bonds = 0;
        for (uint256 secret = 1; secret <= 6; secret++) {
            (uint256 bond,) = _bondOf(pool, secret);
            bonds += bond;
            if (bond != 0) assertEq(bond, (8 - conflictsOf[secret]) * BOND, "one ticket's bond per conflict");
        }
        assertEq(bonds, pool.bondsHeld(), "bondsHeld is the sum of the notes");
    }
}

contract CreditPoolInvariantTest is CreditPoolBase {
    CreditPoolHandler handler;

    function setUp() public {
        handler = new CreditPoolHandler();
    }

    function targetContracts() public view returns (address[] memory a) {
        a = new address[](1);
        a[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory s) {
        s = new FuzzSelector[](1);
        s[0].addr = address(handler);
        s[0].selectors = new bytes4[](8);
        s[0].selectors[0] = CreditPoolHandler.deposit.selector;
        s[0].selectors[1] = CreditPoolHandler.claim.selector;
        s[0].selectors[2] = CreditPoolHandler.refund.selector;
        s[0].selectors[3] = CreditPoolHandler.finalize.selector;
        s[0].selectors[4] = CreditPoolHandler.release.selector;
        s[0].selectors[5] = CreditPoolHandler.payout.selector;
        s[0].selectors[6] = CreditPoolHandler.warp.selector;
        s[0].selectors[7] = CreditPoolHandler.burn.selector;
    }

    function invariant_SolventAndSingleSettlement() public view {
        handler.check();
    }
}
