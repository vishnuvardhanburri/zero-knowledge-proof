# API & Dashboard Security Remediation Report (`ZKP-003`–`ZKP-005`, `ZKP-011`–`ZKP-013`, `ZKP-018`–`ZKP-020`, `ZKP-024`)

## ZKP-003 (HIGH) — Per-Request Idempotency Lock & Concurrency Race
- **Root Cause:** `buildServer.ts` instantiated `new IdempotencyPolicy(...)` inside the `/v1/proof/register` request handler, and `IdempotencyStore` had no distributed lock.
- **Fix:** Moved `IdempotencyPolicy` instantiation to server setup in `packages/api/src/api/buildServer.ts`. Added `acquireLock(keyHash, ownerToken, ttlMs)` and `releaseLock(keyHash, ownerToken)` to `IdempotencyStore` (`packages/api/src/domain/ports.ts`), implemented with atomic `SET NX PX` + Lua compare-and-delete in `packages/api/src/infrastructure/auth/RedisIdempotencyStore.ts` and in-memory locking in `packages/api/src/application/idempotency.ts` with `try/finally` release on failure.
- **Verification:** `packages/api/test/remediation-regression.test.ts` sends 5 concurrent requests with the same `Idempotency-Key` and `tenantId`; exactly 1 `registerProof` registry call executes and all 5 return consistent results.

## ZKP-004 (HIGH) — Cross-Tenant Audit & Idempotency Isolation + Empty Audit Serialization
- **Root Cause:** `auditList.ts` did not pass `ctx.tenantId` to `audit.recent()`, `buildServer.ts` did not scope idempotency `keyHash` by `tenantId`, and `openapi.ts` `auditListResponse` had `items: { type: 'array', items: { type: 'object' } }` without `properties`, causing Fastify to strip audit fields to `{}`.
- **Fix:** Updated `packages/api/src/application/useCases/auditList.ts` to pass `ctx.tenantId`, `packages/api/src/api/buildServer.ts` to scope `keyHash(idempKey, ctx.tenantId)`, and `packages/api/src/api/openapi.ts` to define explicit `properties` on `auditListResponse` items.
- **Verification:** `packages/api/test/remediation-regression.test.ts` confirms identical `Idempotency-Key` across two tenants yields separate executions/txHashes and `GET /v1/audit` isolates records per tenant with full fields serialized.

## ZKP-005 (HIGH) — Redis Configuration Not Wired in `parseConfig()`
- **Root Cause:** `packages/api/src/config.ts` never read `ZK_REDIS_URL` or `REDIS_URL`, and `packages/api/src/index.ts` always instantiated in-memory stores.
- **Fix:** Wired `ZK_REDIS_URL` (with `REDIS_URL` fallback) and `ZK_MULTI_INSTANCE` into `parseConfig()` (`packages/api/src/config.ts`), rejecting invalid URLs and failing closed if `ZK_MULTI_INSTANCE=true` without Redis. Added `createBackingStores()` in `packages/api/src/index.ts` to instantiate `RedisNonceStore` and `RedisIdempotencyStore` when `redisUrl` is configured.

## ZKP-011 (MEDIUM) — NonceStore O(N) Array Scan & Unexpired Eviction
- **Fix:** Replaced `Array` scanning in `packages/api/src/infrastructure/auth/NonceStore.ts` with `Map<string, Map<string, number>>` (`tenantId -> (nonce -> expiresAtMs)`). Expired nonces are pruned lazily and on capacity check; unexpired nonces are never evicted to make room (fails closed with `NonceCapacityExceededError`).

## ZKP-012 (MEDIUM) — Dashboard `parseCookies()` Crash on Malformed Percent Encoding
- **Fix:** Wrapped `decodeURIComponent` in `try/catch` in `packages/dashboard/src/server/session.ts`, falling back to raw string instead of throwing `URIError` on authenticated routes. Verified in `packages/dashboard/src/server/session.test.ts`.

## ZKP-013 (MEDIUM) — BN254 Scalar Field Modulus Bounds in API Schemas
- **Fix:** Added `BigInt(v) < BN254_SCALAR_FIELD_ORDER` validation in `packages/api/src/api/schemas.ts` (`fieldDecimal`) and added optional `protocol` / `curve` fields in `openapi.ts`. Tested boundary values `r - 1` (accepted), `r`, and `r + 1` (rejected) in `packages/api/test/remediation-regression.test.ts`.

## ZKP-018, ZKP-019, ZKP-020, ZKP-024 (LOW / INFO)
- `packages/api/src/application/auth.ts`: Strict RFC 3339 timestamp validation (`RFC3339_RE`).
- `packages/api/src/client.ts`: Uses `crypto.randomUUID()` for client nonces.
- `packages/api/src/infrastructure/contracts/RegistryAdapter.ts`: Cross-checks on-chain `vkHash` against local certified manifest before `registerProof`.
- `packages/api/src/application/jobQueue.ts`: Documented as deferred/unwired from live HTTP routes.
