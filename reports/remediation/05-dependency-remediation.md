# Dependency & Supply-Chain Remediation Report (`ZKP-008`)

## Actions Taken
1. **Fail-Closed OSV Scanning:** Removed `continue-on-error: true` from `.github/workflows/osv-scanner.yml`.
2. **Direct Dependency Upgrade:** Upgraded `zod` in `packages/api/package.json` to `^4.6.7` and updated `package-lock.json` cleanly via `npm install` (no `--force`).
3. **Machine-Enforced Exception Register (`osv-exceptions.json` + `scripts/check-osv-exceptions.mjs`):** Reconciled all 10 unresolved advisory groups (`elliptic`, `underscore/jsonpath`, `@opentelemetry/core`, `ws`, `undici`, `brace-expansion`, `fastify/fast-uri`, `cross-spawn`, `vite/vitest/source-map-js`, `js-yaml/glob/minimatch/protobufjs/ip-address`) with `packagePath`, `severity`, `reachability`, `mitigation`, `owner`, and `expiresAt: "2027-03-31"`. Wired `node scripts/check-osv-exceptions.mjs` into `.github/workflows/osv-scanner.yml` so CI fails automatically if any exception expires or drifts from `osv-scanner.toml`.

## `npm audit` Results (Post-Remediation)
- `npm audit --omit=dev`: Exit code `1` — remaining transitive vulnerabilities are in `circomlibjs -> ethers@5.x -> elliptic / ws` (no non-breaking upstream fix in `circomlibjs@0.1.7`), `@opentelemetry/*` (<2.8.0 / <=0.218.0), `undici` (8.0.0–8.12.1), `brace-expansion`, and `underscore` / `jsonpath`.
- `npm audit` (full, including devDependencies): Exit code `1` — 48 vulnerabilities total (13 low, 22 moderate, 12 high, 1 critical), including dev-only `vite <=6.4.3` and `source-map-js`.
- **Policy:** No `npm audit fix --force` was executed to avoid breaking `circomlibjs@0.1.7` compatibility. Remaining transitive advisories are tracked in `osv-scanner.toml` with expiry `2027-03-31`.
