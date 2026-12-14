# Cryptographic Remediation Report (`ZKP-001`, `ZKP-002`, `ZKP-009`, `ZKP-014`, `ZKP-022`, `ZKP-023`)

## ZKP-001 (CRITICAL) — Groth16 Trusted Setup (`vk_gamma_2 == vk_delta_2`)

### Root Cause
`packages/circuit-lib/scripts/keygen.mjs` and `packages/engine/src/keys.ts` previously invoked only `snarkjs.zKey.newZKey` (Groth16 Phase-0) without any Phase-2 circuit-specific `zkey contribute` or `zkey beacon` step. As a result, `vk_gamma_2` and `vk_delta_2` in both committed verification keys (`poseidon-preimage.vkey.json` and `merkle-inclusion.vkey.json`) were identical, enabling an attacker to forge valid-verifying Groth16 proofs for arbitrary public inputs without knowing any witness (`pi_a = G1, pi_b = G2, pi_c = -(vk_x)`).

### Remediation
- Archived compromised Phase-0 verification keys under `packages/circuit-lib/test/fixtures/compromised-phase0/{poseidon-preimage.vkey.json,merkle-inclusion.vkey.json,README.md}` for regression testing.
- Updated `packages/circuit-lib/scripts/keygen.mjs` and `packages/engine/src/keys.ts` to execute:
  1. `groth16 setup` (Phase 0)
  2. CSPRNG `zkey contribute` (Phase 2)
  3. `zkey beacon` (Phase 2 public randomness beacon)
  4. `zkey verify` against R1CS and PTau
  5. `assertSecureVerificationKey(vk)` check
- Added `assertSecureVerificationKey(vk)` in `packages/circuit-lib/src/artifacts.ts`, enforced during `checkArtifacts()`, and in `packages/engine/src/verifier.ts`, enforced before `snarkjs.groth16.verify`.
- Created `packages/circuit-lib/scripts/ceremony.mjs` and `reports/remediation/production-ceremony-runbook.md` for separate multi-party production ceremonies (`init`, `contribute`, `beacon`, `verify`, `export-vkey`).
- Regenerated all development keys, manifests, and Solidity verifiers (`VerifierPoseidonPreimage.sol`, `VerifierMerkleInclusion.sol`, `VerifierClaimAuth.sol`). **Note:** Regenerated keys are **dev-only** keys; production deployment requires executing the multi-party ceremony in `production-ceremony-runbook.md`.

### Verification
- Regression test in `packages/engine/test/engine.integration.test.ts` reproduces the `gamma_2 == delta_2` forgery against the archived Phase-0 vkey (`snarkjs.groth16.verify` returns `true` for forged proof, `assertSecureVerificationKey` throws, and `verifyProof` with the replacement key returns `false` for the same forged proof).

---

## ZKP-002 (CRITICAL) — Unconstrained `merkle-inclusion` `isZero` Output

### Root Cause
`packages/circuit-lib/circuits/merkle-inclusion.circom` computed `isZero` (`IsEqual()` on `computedRoot === root`) as a public output but did not constrain `isZero === 1`, and downstream verifiers (`engine`, `api`, `gatekeeper-lib.mjs`, `VerifierMerkleInclusionAdapter.sol`) did not check `publicSignals[1] === '1'`. A non-member could generate a valid Groth16 proof with `isZero = 0` that every verifier accepted.

### Remediation
- Added `isZero === 1;` in `packages/circuit-lib/circuits/merkle-inclusion.circom` (line 71).
- Recompiled circuit with `circom 2.1.9` (constraints increased from 973 to 974; public signals verified via `snarkjs r1cs info` and `.vkey.json` `nPublic: 2`, ordering `[root, isZero]`).
- Enforced `publicSignals[1] === '1'` in:
  - `packages/engine/src/verifier.ts` (`satisfiesCircuitPredicate`)
  - `packages/api/src/application/useCases/verifyProof.ts` and `registerProof.ts`
  - `packages/cli/scripts/gatekeeper-lib.mjs`
  - `contracts/src/VerifierMerkleInclusionAdapter.sol` (`if (publicInputs[1] != 1) return false;`)
- Added integration and Solidity tests for valid member, wrong leaf, wrong sibling, wrong path bit, wrong root, modified `isZero = 0` output, and non-member witness rejection.

---

## ZKP-009 (MEDIUM) — Missing `ptau16_dev.ptau` on Clean Checkout

### Remediation
- Added root `"pretest": "npm run build -w @zkpe/circuit-lib && npm run build:ptau -w @zkpe/circuit-lib"` in `package.json` so `npm test` on a fresh checkout generates `ptau16_dev.ptau` deterministically verified against its `.sha256` file.
- Corrected misleading determinism comments in `packages/circuit-lib/scripts/build-ptau.mjs`.

## ZKP-014 (MEDIUM) — Unpinned / Quarantined Circom Binary

### Remediation
- Updated `packages/circuit-lib/scripts/common.mjs` to prefer `CIRCOM_BIN` or `circom` (`2.1.9`) on `PATH` before `.tools/`.
- Verified compilation on macOS ARM64 with `circom 2.1.9` (`/Users/vishnuvardhanburri/.cargo/bin/circom`).

## ZKP-022 & ZKP-023 (LOW / INFO) — Merkle Domain Separation & BN254 / Foundry Documentation
- Documented fixed depth (20) and v1 leaf/internal-node hashing semantics vs. future versioned domain-separated upgrade, plus BN254 ~100-128 bit security level and Foundry test environment requirements.
