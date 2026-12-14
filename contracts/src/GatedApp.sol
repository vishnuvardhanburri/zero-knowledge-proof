// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ProofGatekeeper} from "./ProofGatekeeper.sol";

/// @notice Demo consumer proving ProofGatekeeper's pluggability: a faucet
///         that pays out once per authorized (digest, recipient) claim-auth submission.
/// @dev ZKP-007 Threat Model & Authorization:
///      - `claim-auth` v1 proves knowledge of a private Poseidon(2) preimage
///        for `digest` AND binds `recipient` into `[digest, uint160(recipient)]`.
///      - Because knowledge of a preimage alone does not establish beneficiary
///        entitlement if the preimage were leaked, `GatedApp` enforces
///        recipient-specific authorization via `authorizedClaims[digest][recipient]`,
///        alongside `msg.sender == recipient` and one-time payout tracking `paid[ph]`.
contract GatedApp is ProofGatekeeper {
    bytes32 public constant CIRCUIT_ID = bytes32("claim-auth");

    address public immutable admin;
    mapping(uint256 digest => mapping(address recipient => bool)) public authorizedClaims;
    mapping(bytes32 publicInputHash => bool) public paid;
    uint256 public immutable payout;
    uint256 public totalPaid;

    event ClaimAuthorizationSet(uint256 indexed digest, address indexed recipient, bool authorized);
    event Paid(address indexed recipient, bytes32 indexed publicInputHash, uint256 amount);

    /// @notice Accept ETH funding so `claim` payouts have balance.
    receive() external payable {}

    constructor(address registry_, uint256 payout_, uint256 proofMaxAge_)
        ProofGatekeeper(registry_, proofMaxAge_)
    {
        admin = msg.sender;
        payout = payout_;
    }

    /// @notice Authorize or revoke a specific `(digest, recipient)` claim entitlement.
    function setAuthorizedClaim(uint256 digest, address recipient, bool authorized) external {
        if (msg.sender != admin) revert UnauthorizedAdmin(msg.sender);
        if (recipient == address(0)) revert ZeroRecipient();
        authorizedClaims[digest][recipient] = authorized;
        emit ClaimAuthorizationSet(digest, recipient, authorized);
    }

    /// @notice Compute the canonical publicInputHash binding `digest` and `recipient`.
    function boundPublicInputHash(uint256 digest, address recipient) public pure returns (bytes32) {
        uint256[] memory inputs = new uint256[](2);
        inputs[0] = digest;
        inputs[1] = uint256(uint160(recipient));
        return keccak256(abi.encode(inputs));
    }

    /// @notice Claim a payout for an authorized `(digest, recipient)` claim-auth proof.
    ///         Caller must match the proof-bound `recipient`, `(digest, recipient)` must
    ///         be authorized, and each bound publicInputHash can claim only once.
    function claim(uint256 digest, address payable recipient) external {
        if (recipient == address(0)) revert ZeroRecipient();
        if (msg.sender != recipient) revert UnauthorizedClaimer(msg.sender, recipient);
        if (!authorizedClaims[digest][recipient]) revert UnauthorizedClaim(digest, recipient);
        bytes32 ph = boundPublicInputHash(digest, recipient);
        try registry.requireProved(CIRCUIT_ID, ph, proofMaxAge) {}
        catch {
            revert OnlyProved(CIRCUIT_ID, ph);
        }
        if (paid[ph]) revert AlreadyPaid(ph);
        paid[ph] = true;
        totalPaid += payout;
        emit Paid(recipient, ph, payout);
        (bool ok,) = recipient.call{value: payout}("");
        if (!ok) revert TransferFailed(recipient, payout);
    }

    error AlreadyPaid(bytes32 publicInputHash);
    error ZeroRecipient();
    error UnauthorizedAdmin(address caller);
    error UnauthorizedClaim(uint256 digest, address recipient);
    error UnauthorizedClaimer(address caller, address boundRecipient);
    error TransferFailed(address recipient, uint256 amount);
}
