# Smart Contract Security Remediation Report (`ZKP-007`, `ZKP-010`, `ZKP-015`)

## ZKP-007 (HIGH) — `GatedApp` Payout Recipient Not Bound to Proof
- **Root Cause:** `GatedApp.claim(uint256 digest, address payable recipient)` checked only `registry.requireProved(CIRCUIT_ID, keccak256(abi.encode(digest)), proofMaxAge)`, allowing any attacker to front-run a valid registered proof and pass their own `recipient` address to steal the payout.
- **Fix:**
  - Created `packages/circuit-lib/circuits/claim-auth.circom` (`claim-auth@1`), proving `digest === Poseidon([secret, recipientPub])` where `[digest, recipientPub]` are public signals.
  - Added `contracts/src/VerifierClaimAuth.sol` and `contracts/src/VerifierClaimAuthAdapter.sol`.
  - Updated `contracts/src/GatedApp.sol`:
    - `CIRCUIT_ID = bytes32("claim-auth")`.
    - Enforces recipient-specific `authorizedClaims[digest][recipient]` (managed by `admin` via `setAuthorizedClaim(digest, recipient, authorized)`), preventing both unauthorized `(preimage, digest)` self-minting and stolen-preimage claims by unauthorized recipients.
    - `claim(uint256 digest, address payable recipient)` verifies `recipient != address(0)`, `msg.sender == recipient`, `authorizedClaims[digest][recipient]`, computes `boundPublicInputHash(digest, recipient)` over `[digest, uint256(uint160(address(recipient)))]`, enforces `registry.requireProved(CIRCUIT_ID, ph, proofMaxAge)`, marks `paid[ph] = true`, emits `Paid(recipient, ph, payout)` before external `.call{value: payout}("")`, and reverts on transfer failure.
- **Verification:** `contracts/test/ProofGatekeeper.t.sol` (`test_claim_afterProvedProof`, `test_claim_frontRunAttemptReverts`, `test_claim_withoutProofReverts`, `test_claim_onlyOnce`, `test_claim_expiredProofReverts`, `test_claim_revokedAuthorizationReverts`, `test_claim_stolenPreimageUnauthorizedRecipientReverts`, `test_setAuthorizedClaim_onlyAdmin`) all 8 pass.

## ZKP-010 (MEDIUM) — Duplicate `ProofRegistered` Event & `proofLeaves` Consistency
- **Root Cause:** `ZKVerifierRegistry.registerProof` emitted `ProofRegistered` unconditionally even on idempotent replay when `entry.status == ProofStatus.Proved`.
- **Fix:** Moved `emit ProofRegistered(...)` inside `if (entry.status != ProofStatus.Proved)` in `contracts/src/ZKVerifierRegistry.sol`. Note: alternative valid Groth16 proofs for an already-proved `(circuitId, publicInputHash)` are intentionally not appended as separate `proofLeaves` because `proofStatus` tracks one canonical forward-only anchor per statement (`None -> Proved -> Revoked`) and duplicate/replayed submissions for an already-proved statement are idempotent.
- **Verification:** `test_replay_doesNotReemitEvent` in `contracts/test/ZKVerifierRegistry.t.sol` passes.

## ZKP-015 (MEDIUM) — `Ownable2StepUpgradeable`, `__gap`, `maxAge` Overflow, and Slither
- **Fix:**
  - Switched `ZKVerifierRegistry` from `OwnableUpgradeable` to `Ownable2StepUpgradeable` (`__Ownable2Step_init()`), added `uint256[46] private __gap;`, and fixed `requireProved` expiry check to `maxAge != 0 && block.timestamp >= entry.provedAt && block.timestamp - entry.provedAt > maxAge` (preventing overflow when `maxAge == type(uint256).max`).
  - Verified with `forge inspect ZKVerifierRegistry storage-layout` against OpenZeppelin Contracts Upgradeable `v5.7.0` (which uses ERC-7201 namespaced storage for `Initializable`, `OwnableUpgradeable`, `Ownable2StepUpgradeable`, and `PausableUpgradeable`): slots `0..3` (`circuits`, `proofLeaves`, `proofStatus`, `totalProofs`) remain unchanged, and `__gap` occupies slots `4..49`.
  - Narrowed Slither exclusions in `.github/workflows/contracts.yml` to `--filter-paths "VerifierPoseidonPreimage|VerifierMerkleInclusion|VerifierClaimAuth|openzeppelin|forge-std" --exclude naming-conventions,assembly,solc-version --fail-medium`.
- **Slither Results (Verified Post-Final-Edit):** 0 High findings; 4 informational/low/false-positive findings (`incorrect-equality` on enum `ProofStatus.Revoked`, `timestamp` on `requireProved`, `low-level-calls` on `GatedApp.claim` `.call`, and `unused-state` on `__gap`).
