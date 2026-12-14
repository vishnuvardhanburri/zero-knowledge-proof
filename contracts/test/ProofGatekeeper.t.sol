// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {ZKVerifierRegistry} from "../src/ZKVerifierRegistry.sol";
import {ProofGatekeeper} from "../src/ProofGatekeeper.sol";
import {GatedApp} from "../src/GatedApp.sol";
import {RegistryBase} from "./RegistryBase.t.sol";

contract GatedAppTest is RegistryBase {
    GatedApp app;
    address payable recipient;

    function setUp() public override {
        super.setUp();
        vm.deal(address(0xdead), 100 ether);
        app = new GatedApp(address(registry), 1 ether, 0); // no expiry
        vm.deal(address(app), 100 ether);
        // Bound recipient matches claimAuthFixture().publicInputs[1]
        recipient = payable(address(uint160(claimAuthFixture().publicInputs[1])));
        app.setAuthorizedClaim(claimAuthFixture().publicInputs[0], recipient, true);
    }

    function test_claim_afterProvedProof() public {
        RegistryBase.ProofFixture memory f = claimAuthFixture();
        uint256 digest = f.publicInputs[0];
        bytes32 ph = publicInputHash(CLAIM_AUTH_ID, f.publicInputs);
        vm.prank(prover);
        registry.registerProof(CLAIM_AUTH_ID, f.vkHash, f.a, f.b, f.c, f.publicInputs);

        uint256 balanceBefore = recipient.balance;
        vm.prank(recipient);
        app.claim(digest, recipient);
        assertEq(recipient.balance, balanceBefore + 1 ether);
        assertTrue(app.paid(ph));
        assertEq(app.totalPaid(), 1 ether);
    }

    function test_claim_frontRunAttemptReverts() public {
        RegistryBase.ProofFixture memory f = claimAuthFixture();
        uint256 digest = f.publicInputs[0];
        vm.prank(prover);
        registry.registerProof(CLAIM_AUTH_ID, f.vkHash, f.a, f.b, f.c, f.publicInputs);

        address payable attacker = payable(makeAddr("attacker"));
        // Attacker tries to redirect payout to themselves -> UnauthorizedClaim
        vm.expectRevert(
            abi.encodeWithSelector(GatedApp.UnauthorizedClaim.selector, digest, attacker)
        );
        vm.prank(attacker);
        app.claim(digest, attacker);

        // Attacker tries to call with legitimate recipient -> UnauthorizedClaimer
        vm.expectRevert(
            abi.encodeWithSelector(GatedApp.UnauthorizedClaimer.selector, attacker, recipient)
        );
        vm.prank(attacker);
        app.claim(digest, recipient);
    }

    function test_claim_withoutProofReverts() public {
        uint256 digest = 123456;
        app.setAuthorizedClaim(digest, recipient, true);
        bytes32 ph = app.boundPublicInputHash(digest, recipient);
        vm.expectRevert(
            abi.encodeWithSelector(
                ProofGatekeeper.OnlyProved.selector, CLAIM_AUTH_ID, ph
            )
        );
        vm.prank(recipient);
        app.claim(digest, recipient);
    }

    function test_claim_onlyOnce() public {
        RegistryBase.ProofFixture memory f = claimAuthFixture();
        uint256 digest = f.publicInputs[0];
        bytes32 ph = publicInputHash(CLAIM_AUTH_ID, f.publicInputs);
        vm.prank(prover);
        registry.registerProof(CLAIM_AUTH_ID, f.vkHash, f.a, f.b, f.c, f.publicInputs);
        vm.prank(recipient);
        app.claim(digest, recipient);
        vm.expectRevert(abi.encodeWithSelector(GatedApp.AlreadyPaid.selector, ph));
        vm.prank(recipient);
        app.claim(digest, recipient);
    }

    function test_claim_expiredProofReverts() public {
        GatedApp expiring = new GatedApp(address(registry), 1 ether, 100);
        RegistryBase.ProofFixture memory f = claimAuthFixture();
        uint256 digest = f.publicInputs[0];
        expiring.setAuthorizedClaim(digest, recipient, true);
        bytes32 ph = publicInputHash(CLAIM_AUTH_ID, f.publicInputs);
        vm.prank(prover);
        registry.registerProof(CLAIM_AUTH_ID, f.vkHash, f.a, f.b, f.c, f.publicInputs);
        vm.warp(block.timestamp + 101);
        vm.expectRevert(
            abi.encodeWithSelector(
                ProofGatekeeper.OnlyProved.selector, CLAIM_AUTH_ID, ph
            )
        );
        vm.prank(recipient);
        expiring.claim(digest, recipient);
    }

    function test_claim_revokedAuthorizationReverts() public {
        RegistryBase.ProofFixture memory f = claimAuthFixture();
        uint256 digest = f.publicInputs[0];
        app.setAuthorizedClaim(digest, recipient, false);
        vm.prank(prover);
        registry.registerProof(CLAIM_AUTH_ID, f.vkHash, f.a, f.b, f.c, f.publicInputs);

        vm.expectRevert(abi.encodeWithSelector(GatedApp.UnauthorizedClaim.selector, digest, recipient));
        vm.prank(recipient);
        app.claim(digest, recipient);
    }

    function test_claim_stolenPreimageUnauthorizedRecipientReverts() public {
        // Even if an attacker obtains the preimage for an authorized digest `D`
        // and calls claim() from their own address, recipient-specific authorization
        // rejects them because `authorizedClaims[D][attacker]` is false.
        RegistryBase.ProofFixture memory f = claimAuthFixture();
        uint256 digest = f.publicInputs[0];
        address payable attacker = payable(makeAddr("attacker"));
        vm.expectRevert(abi.encodeWithSelector(GatedApp.UnauthorizedClaim.selector, digest, attacker));
        vm.prank(attacker);
        app.claim(digest, attacker);
    }

    function test_setAuthorizedClaim_onlyAdmin() public {
        address attacker = makeAddr("attacker");
        vm.expectRevert(abi.encodeWithSelector(GatedApp.UnauthorizedAdmin.selector, attacker));
        vm.prank(attacker);
        app.setAuthorizedClaim(999, recipient, true);
    }
}
