# Regression Test Results (Post-Final-Edit Execution)

All checks below were executed **after** the final source edits on branch `repair/security-baseline-2026-12-14`.

## 1. Monorepo Build, Lint, Typecheck, Tests & Certification

Command:
`npm run build && npm run lint && npm run typecheck && npm test && npm run check && npm run certify -w @zkpe/circuit-lib`
- **Exit code:** `0` (`PASS`)
- **Packages built:** `7/7` (`@zkpe/proof-format`, `@zkpe/circuit-lib`, `@zkpe/keys`, `@zkpe/engine`, `@zkpe/api`, `@zkpe/cli`, `@zkpe/dashboard`)
- **Lint (`eslint --max-warnings 0`):** `7/7` (`PASS`)
- **Typecheck (`tsc --noEmit`):** `7/7` (`PASS`)
- **Workspace Test Suites (`vitest run`):**

| Package | Test Files | Passed | Failed | Skipped | Status |
|---|---:|---:|---:|---:|---|
| `@zkpe/keys` | 4 | 39 | 0 | 0 | `PASS` |
| `@zkpe/proof-format` | 7 | 60 | 0 | 0 | `PASS` |
| `@zkpe/circuit-lib` | 5 | 34 | 0 | 0 | `PASS` |
| `@zkpe/dashboard` | 4 | 13 | 0 | 0 | `PASS` |
| `@zkpe/cli` | 7 | 76 | 0 | 0 | `PASS` |
| `@zkpe/api` | 9 | 132 | 0 | 0 | `PASS` |
| `@zkpe/engine` | 6 | 34 | 0 | 0 | `PASS` |
| **Total JS/TS** | **42** | **388** | **0** | **0** | **`PASS`** |

- **`npm run check`:** `11/11` Turborepo tasks succeeded (`PASS`).
- **`npm run certify -w @zkpe/circuit-lib`:** `poseidon-preimage`, `merkle-inclusion`, and `claim-auth` all matched certified manifests (`PASS`).

## 2. Foundry Solidity Tests, Fuzzing & Invariants

Command (in `contracts/`):
`forge build && forge test && forge test --fuzz-runs 1000 && forge test --match-test invariant`
- **Compiler:** Solc `0.8.27`
- **Total Suites:** `8 passed` (`50` tests passed, `0` failed, `0` skipped)
  - `CanonicalHashTest` (4), `UpgradeAndPauseTest` (9), `ZKVerifierRegistryTest` (23), `GatedAppTest` (8, including `test_claim_stolenPreimageUnauthorizedRecipientReverts`, `test_claim_revokedAuthorizationReverts`, and `test_setAuthorizedClaim_onlyAdmin`), `RegistryFuzzTest` (3 tests × 1000 fuzz runs), `RegistryInvariantsTest` (`invariant_appendOnlyLedger`, `invariant_statusNeverRegresses`, `invariant_tamperIsInert` — 64 runs, 4096 calls, 0 reverts).
- **Status:** `PASS`

## 3. Docker Production Build & Live Two-Instance Redis Verification
- `docker build -t zkpe-api:test .`: Exit code `0` (`PASS` — multi-stage `node:22-alpine` non-root production image).
- Live two-instance verification against `redis:7-alpine` container (`ZK_MULTI_INSTANCE=true`, `ZK_REDIS_URL=redis://127.0.0.1:16379`): `PASS` (`LIVE_REDIS_TWO_INSTANCE_TEST_PASS` — 4 concurrent `/v1/proofs/register` requests across 2 instances produced 1 registry write; identical `Idempotency-Key` on `tenantB` isolated; nonce `n-1` from `app1` rejected with `401` on `app2`).

## 3. Slither Static Analysis

Command (in `contracts/`):
`slither . --filter-paths "VerifierPoseidonPreimage|VerifierMerkleInclusion|VerifierClaimAuth|openzeppelin|forge-std" --exclude naming-conventions,assembly,solc-version --fail-medium`
- **Findings:** `4` total (`0` High; `1` enum `incorrect-equality` false positive on `entry.status == ProofStatus.Revoked`; `1` `timestamp` on `requireProved` expiry; `1` `low-level-calls` on `GatedApp.claim`; `1` `unused-state` on OZ `__gap`).

## 4. Dependency Audit

- `npm audit --omit=dev`: Exit code `1` (transitive advisories in `circomlibjs -> ethers v5 -> elliptic/ws`, `@opentelemetry/*`, `undici`, `brace-expansion`, `underscore/jsonpath`).
- `npm audit`: Exit code `1` (48 vulnerabilities total: 13 low, 22 moderate, 12 high, 1 critical).

## 5. Untested / Live-Environment-Dependent Areas
- Live GitHub Actions workflow execution on GitHub-hosted Linux runners (`NOT TESTED` locally — verified via unit tests in `gatekeeper.test.ts` and workflow inspection).
- Live Redis two-instance integration test (`NOT TESTED` against a live Redis server — verified via mocked/in-memory port contracts and `config.ts` / `index.ts` tests).
- Production multi-party trusted setup ceremony (`NOT EXECUTED` — runbook and `ceremony.mjs` provided).
