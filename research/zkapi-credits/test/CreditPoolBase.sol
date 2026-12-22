// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Cheats} from "shadenet-test/Cheats.sol";
import {PoseidonT2} from "shadenet/PoseidonT2.sol";
import {PoseidonT3} from "shadenet/PoseidonT3.sol";
import {GatewayRegistry} from "shadenet/GatewayRegistry.sol";
import {IWithdrawVerifier} from "shadenet/StakedReputationSet.sol";
import {CreditPool, ITicketVerifier, IOperatorRegistry} from "../contracts/CreditPool.sol";

/// Stands in for the Groth16 pairing so the state machine can be driven with many tickets. The
/// ticket algebra (share line, nullifier) is still real; CreditPool.real.t.sol has real proofs.
contract StubTicketVerifier is ITicketVerifier {
    function verifyProof(uint256[2] calldata a, uint256[2][2] calldata, uint256[2] calldata, uint256[5] calldata s)
        external
        pure
        returns (bool)
    {
        return a[0] == uint256(keccak256(abi.encode(s)));
    }
}

contract StubBondVerifier is IWithdrawVerifier {
    function verify(uint256 leaf, uint256 limit, bytes32 context, bytes calldata proof) external pure returns (bool) {
        return keccak256(proof) == keccak256(abi.encode(leaf, limit, context));
    }
}

contract CreditPoolBase is Cheats {
    uint256 constant F = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 constant PRICE = 0.001 ether;
    uint256 constant BOND = 0.003 ether; // per ticket
    uint64 constant SPEND_WINDOW = 30 days;
    uint64 constant CLAIM_WINDOW = 37 days;
    uint64 constant REFUND_DELAY = 2 days;
    address constant OP_A = address(0xA11CE);
    address constant OP_B = address(0xB0B);
    address constant USER = address(0x5EED);

    GatewayRegistry registry;

    function _registry() internal returns (GatewayRegistry r) {
        r = new GatewayRegistry(1 ether, 1 days, 1 days, address(this));
        address[2] memory ops = [OP_A, OP_B];
        for (uint256 i = 0; i < 2; i++) {
            vm.deal(ops[i], 1 ether);
            vm.prank(ops[i]);
            r.register{value: 1 ether}();
        }
    }

    function _config() internal view returns (CreditPool.Config memory c) {
        c.price = PRICE;
        c.bondPerTicket = BOND;
        c.spendDeadline = uint64(block.timestamp) + SPEND_WINDOW;
        c.claimDeadline = uint64(block.timestamp) + CLAIM_WINDOW;
        c.refundDelay = REFUND_DELAY;
        c.tiers = new uint256[](2);
        c.tiers[0] = 8;
        c.tiers[1] = 32;
    }

    function _idc(uint256 secret) internal pure returns (uint256) {
        return PoseidonT2.hash([secret]);
    }

    function _hash2(uint256 a, uint256 b) internal pure returns (uint256) {
        return PoseidonT3.hash([a, b]);
    }

    function _deposit(CreditPool pool, uint256 secret, uint256 tickets) internal {
        pool.deposit{value: tickets * (PRICE + BOND)}(_idc(secret), tickets);
    }

    /// Slope a1 is any value fixed by (secret, index); the pool never sees how it was derived.
    function _nullifier(uint256 secret, uint256 index) internal pure returns (uint256) {
        return PoseidonT2.hash([_slope(secret, index)]);
    }

    function _slope(uint256 secret, uint256 index) internal pure returns (uint256) {
        return PoseidonT3.hash([secret, index]);
    }

    function _ticket(CreditPool pool, uint256 secret, uint256 index, uint256 x)
        internal
        view
        returns (CreditPool.Ticket memory t)
    {
        t.root = pool.currentRoot();
        t.nullifier = _nullifier(secret, index);
        t.y = addmod(secret, mulmod(_slope(secret, index), x, F), F);
        t.a[0] = uint256(keccak256(abi.encode([t.y, t.root, t.nullifier, x, pool.TERM()])));
    }

    function _one(CreditPool.Ticket memory t) internal pure returns (CreditPool.Ticket[] memory ts) {
        ts = new CreditPool.Ticket[](1);
        ts[0] = t;
    }

    function _one(bytes32 d) internal pure returns (bytes32[] memory ds) {
        ds = new bytes32[](1);
        ds[0] = d;
    }

    function _one(uint256 n) internal pure returns (uint256[] memory ns) {
        ns = new uint256[](1);
        ns[0] = n;
    }

    function _claim(CreditPool pool, address op, uint256 secret, uint256 index, bytes32 digest)
        internal
        returns (uint256)
    {
        CreditPool.Ticket memory t = _ticket(pool, secret, index, pool.claimSignal(op, digest));
        return pool.claimBatch(op, _one(digest), _one(t));
    }

    /// Tickets 0..count-1 of one note in one transaction, each for its own session.
    function _claimMany(CreditPool pool, address op, uint256 secret, uint256 count) internal returns (uint256) {
        bytes32[] memory ds = new bytes32[](count);
        CreditPool.Ticket[] memory ts = new CreditPool.Ticket[](count);
        for (uint256 i = 0; i < count; i++) {
            ds[i] = keccak256(abi.encode(op, i));
            ts[i] = _ticket(pool, secret, i, pool.claimSignal(op, ds[i]));
        }
        return pool.claimBatch(op, ds, ts);
    }

    function _bondOf(CreditPool pool, uint256 secret) internal view returns (uint256 bond, bool slashed) {
        (, bond, slashed) = pool.notes(_idc(secret));
    }

    function _refund(CreditPool pool, address to, uint256 secret, uint256 index) internal {
        CreditPool.Ticket memory t = _ticket(pool, secret, index, pool.refundSignal(to));
        pool.requestRefunds(to, _one(t));
    }

    function _solvent(CreditPool pool) internal view {
        assertEq(
            address(pool).balance,
            pool.unsettledTickets() * PRICE + pool.bondsHeld() + pool.totalOwed(),
            "balance == unsettled + bonds + owed"
        );
    }
}
