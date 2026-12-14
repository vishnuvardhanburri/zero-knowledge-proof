# Phase 0 — Baseline & Safety Record

**Repository:** `https://github.com/vishnuvardhanburri/zero-knowledge-proof`
**Branch:** `repair/security-baseline-2026-12-14`
**Base Commit:** `11b74d396129b42cb152b9327d196fe041393c15` (`main`)
**Date:** 2026-12-14

## 1. Environment & Toolchain Versions
- **OS:** macOS 27.0.1 (Darwin 27.0.0 arm64, Apple M4, 10 CPUs, 16 GiB RAM)
- **Node.js:** `v22.22.1`
- **npm:** `10.9.4`
- **Circom:** `circom compiler 2.1.9` (`/Users/vishnuvardhanburri/.cargo/bin/circom`) — note: bundled `.tools/circom-macos-*` failed with exit code `137` (`SIGKILL` / `com.apple.quarantine`)
- **snarkjs:** `0.7.6`
- **Foundry (`forge`):** `1.10.1-Homebrew` (`7c15a1dd0c`)
- **Solidity (`solc`):** `0.8.27`
- **Submodules:** `contracts/lib/{forge-std,openzeppelin-contracts,openzeppelin-contracts-upgradeable}` initialized from `.gitmodules`.

## 2. Baseline Command Results (Pre-Remediation)
| Command | Exit Code | Result | Notes |
|---|---|---|---|
| `npm ci` | `0` | PASS (with warnings) | `EBADENGINE` for `jsdom@30.0.1`; `49 vulnerabilities` |
| `npm run build` | `0` | PASS | 7/7 packages |
| `npm run lint` | `0` | PASS | 7/7 packages |
| `npm run typecheck` | `0` | PASS | 7/7 packages |
| `npm test` | `1` | **FAIL** | `@zkpe/engine#test` failed: `DevPtauError: dev PTau missing` (`ptau16_dev.ptau` gitignored) |
| `npm run check` | `1` | **FAIL** | Failed at `npm test` |
| `npm run certify -w @zkpe/circuit-lib` | `0` | PASS | Matched pre-remediation Phase-0 manifests |
| `cd contracts && forge build` | `0` | PASS | 60 files compiled with Solc 0.8.27 (warnings only) |
| `cd contracts && forge test` | `0` | PASS | 43/43 tests across 8 suites |
| `cd contracts && forge test --fuzz-runs 1000` | `0` | PASS | 1000 fuzz runs passed |
| `cd contracts && forge test --match-test invariant` | `0` | PASS | 64 runs, 4096 calls (`Handler.registerValid` only) |
