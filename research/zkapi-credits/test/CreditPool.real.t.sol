// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// The pool with the production Groth16 verifiers and real proofs from fixtures/tickets.json
// (`node fixtures/generate.mjs`). Also pins that Solidity and JavaScript agree on TERM, on both
// signals, on the bond context and on the tree root.

import {Groth16Verifier} from "shadenet/RlnGroth16Verifier.sol";
import {WithdrawGroth16Verifier} from "shadenet/WithdrawGroth16Verifier.sol";
import {WithdrawVerifier} from "shadenet/WithdrawVerifier.sol";
import {CreditPoolBase} from "./CreditPoolBase.sol";
import {CreditPool, ITicketVerifier, IOperatorRegistry} from "../contracts/CreditPool.sol";

contract CreditPoolRealProofTest is CreditPoolBase {
    address constant POOL = 0x0000000000000000000000000000000000c4ed17;
    uint256 constant SECRET = 111; // the repo's public demo secret
    CreditPool pool;
    string json;

    function setUp() public {
        registry = _registry();
        CreditPool.Config memory c = _config();
        bytes memory args = abi.encode(
            ITicketVerifier(address(new Groth16Verifier())),
            new WithdrawVerifier(new WithdrawGroth16Verifier()),
            IOperatorRegistry(address(registry)),
            c
        );
        deployAt(POOL, abi.encodePacked(type(CreditPool).creationCode, args));
        pool = CreditPool(POOL);
        vm.deal(address(this), 10 ether);
        _deposit(pool, 222, 32);
        _deposit(pool, SECRET, 8);
        json = vm.readFile("fixtures/tickets.json");
    }

    function _load(string memory key) internal view returns (CreditPool.Ticket[] memory) {
        return _one(abi.decode(vm.parseJsonBytes(json, key), (CreditPool.Ticket)));
    }

    function _digest(string memory key) internal view returns (bytes32) {
        return abi.decode(vm.parseJsonBytes(json, key), (bytes32));
    }

    function test_Real_EncodingsMatchJavaScript() public view {
        assertEq(pool.TERM(), vm.parseJsonUint(json, ".term"), "term");
        assertEq(pool.currentRoot(), vm.parseJsonUint(json, ".root"), "root");
        assertEq(pool.claimSignal(OP_A, _digest(".digestA")), vm.parseJsonUint(json, ".claimSignalA"), "claim signal");
        assertEq(pool.refundSignal(USER), vm.parseJsonUint(json, ".refundSignal"), "refund signal");
    }

    function test_Real_ClaimThenDoubleSpendSlashes() public {
        assertEq(pool.claimBatch(OP_A, _one(_digest(".digestA")), _load(".claimA")), PRICE);
        // The same ticket spent at a second operator: the pool solves for the secret.
        assertEq(pool.claimBatch(OP_B, _one(_digest(".digestB")), _load(".claimB")), PRICE);
        (uint256 bond, bool slashed) = _bondOf(pool, SECRET);
        assertTrue(slashed, "the recovered secret named the real note");
        assertEq(bond, 7 * BOND, "one ticket's bond is gone");
        _solvent(pool);
    }

    function test_Real_RefundOfAnUnspentTicket() public {
        CreditPool.Ticket[] memory t = _load(".refund");
        pool.requestRefunds(USER, t);
        vm.warp(block.timestamp + REFUND_DELAY);
        pool.finalizeRefunds(_one(t[0].nullifier));
        pool.payout(USER);
        assertEq(USER.balance, PRICE);
    }

    function test_Real_TamperedOrRedirectedProofIsRefused() public {
        CreditPool.Ticket[] memory t = _load(".claimA");
        bytes32[] memory d = _one(_digest(".digestA"));
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.claimBatch(OP_B, d, t);
        t[0].y = addmod(t[0].y, 1, F);
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.claimBatch(OP_A, d, t);
    }

    /// nullifier + p is the same field element. If it verified, one ticket would pay many times.
    function test_Real_NullifierAliasIsRefused() public {
        CreditPool.Ticket[] memory t = _load(".claimA");
        bytes32[] memory d = _one(_digest(".digestA"));
        pool.claimBatch(OP_A, d, t);
        t[0].nullifier += F;
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.claimBatch(OP_A, d, t);
    }

    function test_Real_BondReleaseWithTheWithdrawCircuit() public {
        bytes memory proof = vm.parseJsonBytes(json, ".bondProof");
        uint256 idc = _idc(SECRET);
        vm.warp(pool.CLAIM_DEADLINE() + 1);
        vm.expectRevert(CreditPool.BadProof.selector);
        pool.releaseBond(idc, OP_B, proof);
        pool.releaseBond(idc, USER, proof);
        assertEq(pool.owed(USER), 8 * BOND);
    }
}
