# CI/CD & Supply-Chain Remediation Report (`ZKP-006`, `ZKP-016`, `ZKP-017`)

## ZKP-006 (HIGH) — Unbound Static CI Proof & Fail-Open Gatekeeper / Release Gates
- **Root Cause:** `.github/workflows/gatekeeper.yml` and `.github/workflows/release.yml` verified a static `.gitgate/gate-envelope.json` unbound to the PR/release commit, release artifact digest, or SBOM digest, and `.github/actions/zk-verify/action.yml` / `gatekeeper-lib.mjs` skipped API/on-chain/context checks silently when env vars were absent.
- **Fix:**
  - Defined `ReleaseContext` (`repository`, `commitSha`, `releaseArtifactDigest`, `sbomDigest`, `circuitId`, `circuitVersion`, `vkHash`, `artifactHash`) and `computeReleaseContextHash()` in `packages/proof-format/src/{types.ts,envelope.ts}`.
  - Updated `packages/cli/scripts/gatekeeper-lib.mjs` and `packages/cli/scripts/gatekeeper-probe.mjs` to enforce `--require-context` (verifying `releaseContext` fields match expected CI context and `Poseidon(BigInt(ctxHash) % r)` matches `publicInputs[0]`) and `--require-on-chain` (failing closed if RPC/proxy config is missing).
  - Updated `.github/actions/zk-verify/action.yml` to add `require-context`, `require-on-chain`, `require-api`, `expected-repo`, `expected-sha`, `expected-artifact-digest`, `expected-sbom-digest`, failing closed when `require-api=true` and `api_url`/`api_key` are missing.
  - Updated `.github/workflows/gatekeeper.yml` (`pull_request` trigger, fail-closed `require-context: 'true'`, no privileged write token on untrusted PR code) and `.github/workflows/release.yml` (runs `build`, `lint`, `typecheck`, `test`, `certify`, `osv-scanner`, generates release tarball + SPDX SBOM, and passes their SHA-256 digests into `zk-verify`).
- **Verification:** `packages/cli/test/gatekeeper.test.ts` tests static envelope rejection, modified commit SHA, modified SBOM digest, modified release digest, wrong VK, wrong artifact hash, and missing registry config.
- **Assumption:** Digest binding proves cryptographic linkage between the proof and the computed artifact/SBOM digests at verification time; truthfulness of the SBOM itself depends on authenticated CI build/provenance runners.

## ZKP-016 (LOW) — PR Comment JSON Sanitization
- **Fix:** Escaped backticks (`replace(/```/g, '\\`\\`\\`')`) on untrusted report fields before rendering PR comments in `.github/workflows/gatekeeper.yml`.

## ZKP-017 (LOW) — CLI `--env` Path Traversal
- **Fix:** Validated `--env` against `/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/` in `packages/cli/src/env.ts` before path resolution.
