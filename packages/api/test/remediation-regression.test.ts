/**
 * Security remediation regression suite (2026-12-14):
 *  - ZKP-002: API rejects merkle-inclusion when isZero !== "1"
 *  - ZKP-003: Single-server & two-server Redis concurrent idempotency lock + failed lock release
 *  - ZKP-004: Cross-tenant idempotency isolation & /v1/audit tenant filtering + serialization
 *  - ZKP-005: parseConfig ZK_REDIS_URL / REDIS_URL / ZK_MULTI_INSTANCE fail-closed + createBackingStores
 *  - ZKP-011: NonceStore never evicts unexpired nonces at capacity
 *  - ZKP-013: BN254 scalar field bounds (r-1, r, r+1) + protocol/curve metadata
 *  - ZKP-018: Strict RFC 3339 timestamp validation
 */

import { describe, it, expect } from 'vitest';
import RedisMock from 'ioredis-mock';
import { BN254_SCALAR_FIELD_ORDER, type Groth16Proof } from '@zkpe/proof-format';
import {
  buildServer,
  parseConfig,
  ConfigError,
  EnvSecretStore,
  NonceStore,
  InMemoryIdempotencyStore,
  AuditLog,
  Metrics,
  NoopTracer,
  canonicalString,
  hmacSha256Hex,
} from '../src/index.js';
import { createBackingStores } from '../src/index.js';
import { RedisNonceStore } from '../src/infrastructure/auth/RedisNonceStore.js';
import { RedisIdempotencyStore } from '../src/infrastructure/auth/RedisIdempotencyStore.js';
import type { EnginePort, RegistryReadPort, RegistryWritePort } from '../src/domain/ports.js';

const SECRET_A = 'a'.repeat(32);
const SECRET_B = 'b'.repeat(32);

const BASE_ENV: NodeJS.ProcessEnv = {
  ZK_API_KEYS: `clientA:${SECRET_A}:read,submit,write,audit:tenantA;clientB:${SECRET_B}:read,submit,write,audit:tenantB`,
  ZK_OTEL_DISABLED: 'true',
  ZK_LOG_LEVEL: 'silent',
  ZK_RATE_CAPACITY: '1000',
  ZK_RATE_REFILL_PER_MINUTE: '1000',
  ZK_RATE_VERIFY_CAPACITY: '1000',
  ZK_RATE_VERIFY_REFILL_PER_MINUTE: '1000',
};

const VALID_PROOF: Groth16Proof = {
  pi_a: ['1', '2', '3'],
  pi_b: [
    ['1', '2'],
    ['3', '4'],
    ['5', '6'],
  ],
  pi_c: ['1', '2', '3'],
};

let seq = 0;
function signHeaders(
  clientId: string,
  secret: string,
  method: string,
  path: string,
  query = '',
  body: unknown = null,
  extra: Record<string, string> = {},
) {
  const nonce = `reg-${++seq}-${Date.now()}`;
  const ts = new Date().toISOString();
  const canonical = canonicalString({
    method,
    path,
    query,
    headers: { 'x-zk-key': clientId, 'x-zk-nonce': nonce, 'x-zk-timestamp': ts },
    bodyJson: body ?? null,
  });
  return {
    'content-type': 'application/json',
    'x-zk-key': clientId,
    'x-zk-nonce': nonce,
    'x-zk-timestamp': ts,
    'x-zk-signature': hmacSha256Hex(secret, canonical),
    ...extra,
  };
}

function makeFakeEngine(): EnginePort {
  return {
    async listCircuits() {
      return [
        { circuitId: 'poseidon-preimage', version: '1.0.0', label: 'poseidon-preimage@1.0.0', nPublic: 1, artifactsReady: true },
        { circuitId: 'merkle-inclusion', version: '1.0.0', label: 'merkle-inclusion@1.0.0', nPublic: 2, artifactsReady: true },
      ];
    },
    async verify(circuitId) {
      await new Promise((r) => setTimeout(r, 15));
      return { valid: true, circuitId };
    },
    async healthy() {
      return true;
    },
  };
}

function makeAsyncRegistry(shouldFailOnce = false): RegistryReadPort & RegistryWritePort & { calls: number } {
  let failed = false;
  const reg = {
    calls: 0,
    async getCircuit() {
      return { verifier: '0x0000000000000000000000000000000000000001', vkHash: '0x' + 'ab'.repeat(32), active: true };
    },
    async healthy() {
      return true;
    },
    async getProofStatus() {
      return { status: 'proved' as const, provedAt: '1700000000' };
    },
    async registryInfo() {
      return { proxy: '0x1', schemaVersion: '1', totalProofs: '1', paused: false, circuits: {} };
    },
    async registerProof() {
      if (shouldFailOnce && !failed) {
        failed = true;
        throw new Error('transient rpc failure');
      }
      await new Promise((r) => setTimeout(r, 25));
      reg.calls += 1;
      return { txHash: '0x' + String(reg.calls).padStart(64, '0') };
    },
  };
  return reg;
}

describe('ZKP-003: idempotency concurrency & distributed Redis locking', () => {
  it('5 concurrent requests with async registry execute registerProof exactly once', async () => {
    const reg = makeAsyncRegistry();
    const app = await buildServer({
      config: parseConfig(BASE_ENV),
      engine: makeFakeEngine(),
      registryRead: reg,
      registryWrite: reg,
      secrets: new EnvSecretStore(BASE_ENV.ZK_API_KEYS!),
      nonces: new NonceStore(),
      idempotencyStore: new InMemoryIdempotencyStore(),
      audit: new AuditLog(),
      metrics: new Metrics(),
      clock: { nowMs: () => Date.now() },
      tracer: new NoopTracer(),
    });
    await app.ready();

    const body = { circuitId: 'poseidon-preimage', proof: VALID_PROOF, publicInputs: ['42'] };
    const results = await Promise.all(
      Array.from({ length: 5 }, () =>
        app.inject({
          method: 'POST',
          url: '/v1/proofs/register',
          headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/register', '', body, {
            'idempotency-key': 'concurrent-single-01',
          }),
          payload: body,
        }),
      ),
    );
    expect(results.every((r) => r.statusCode === 200)).toBe(true);
    expect(reg.calls).toBe(1);
    expect(new Set(results.map((r) => r.json().txHash)).size).toBe(1);
    await app.close();
  });

  it('two server instances sharing Redis serialize concurrent registrations and release lock on failure', async () => {
    const redis = new (RedisMock as unknown as new () => import('ioredis').Redis)();
    const reg = makeAsyncRegistry(true);
    const makeApp = () =>
      buildServer({
        config: parseConfig(BASE_ENV),
        engine: makeFakeEngine(),
        registryRead: reg,
        registryWrite: reg,
        secrets: new EnvSecretStore(BASE_ENV.ZK_API_KEYS!),
        nonces: new RedisNonceStore(redis),
        idempotencyStore: new RedisIdempotencyStore(redis),
        audit: new AuditLog(),
        metrics: new Metrics(),
        clock: { nowMs: () => Date.now() },
        tracer: new NoopTracer(),
      });

    const app1 = await makeApp();
    const app2 = await makeApp();
    await Promise.all([app1.ready(), app2.ready()]);

    const body = { circuitId: 'poseidon-preimage', proof: VALID_PROOF, publicInputs: ['77'] };
    // First attempt fails transiently — lock must be released cleanly
    const failRes = await app1.inject({
      method: 'POST',
      url: '/v1/proofs/register',
      headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/register', '', body, {
        'idempotency-key': 'redis-two-srv-01',
      }),
      payload: body,
    });
    expect(failRes.statusCode).toBe(502);

    // Concurrent retries across both servers must succeed with exactly 1 chain write
    const results = await Promise.all([
      app1.inject({
        method: 'POST',
        url: '/v1/proofs/register',
        headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/register', '', body, {
          'idempotency-key': 'redis-two-srv-01',
        }),
        payload: body,
      }),
      app2.inject({
        method: 'POST',
        url: '/v1/proofs/register',
        headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/register', '', body, {
          'idempotency-key': 'redis-two-srv-01',
        }),
        payload: body,
      }),
      app1.inject({
        method: 'POST',
        url: '/v1/proofs/register',
        headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/register', '', body, {
          'idempotency-key': 'redis-two-srv-01',
        }),
        payload: body,
      }),
    ]);
    expect(results.every((r) => r.statusCode === 200)).toBe(true);
    expect(reg.calls).toBe(1);
    await Promise.all([app1.close(), app2.close()]);
  });
});

describe('ZKP-004: cross-tenant idempotency & /v1/audit isolation', () => {
  it('isolates identical idempotency keys and audit logs across tenants, preserving audit fields', async () => {
    const reg = makeAsyncRegistry();
    const app = await buildServer({
      config: parseConfig(BASE_ENV),
      engine: makeFakeEngine(),
      registryRead: reg,
      registryWrite: reg,
      secrets: new EnvSecretStore(BASE_ENV.ZK_API_KEYS!),
      nonces: new NonceStore(),
      idempotencyStore: new InMemoryIdempotencyStore(),
      audit: new AuditLog(),
      metrics: new Metrics(),
      clock: { nowMs: () => Date.now() },
      tracer: new NoopTracer(),
    });
    await app.ready();

    const body = { circuitId: 'poseidon-preimage', proof: VALID_PROOF, publicInputs: ['99'] };
    const rA = await app.inject({
      method: 'POST',
      url: '/v1/proofs/register',
      headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/register', '', body, {
        'idempotency-key': 'shared-tenant-key-1',
      }),
      payload: body,
    });
    const rB = await app.inject({
      method: 'POST',
      url: '/v1/proofs/register',
      headers: signHeaders('clientB', SECRET_B, 'POST', '/v1/proofs/register', '', body, {
        'idempotency-key': 'shared-tenant-key-1',
      }),
      payload: body,
    });
    expect(rA.statusCode).toBe(200);
    expect(rB.statusCode).toBe(200);
    expect(reg.calls).toBe(2);
    expect(rA.json().txHash).not.toBe(rB.json().txHash);

    const auditB = await app.inject({
      method: 'GET',
      url: '/v1/audit?limit=50',
      headers: signHeaders('clientB', SECRET_B, 'GET', '/v1/audit', 'limit=50', null),
    });
    expect(auditB.statusCode).toBe(200);
    const entries = auditB.json().entries as Array<{ tenantId: string; actor: string; action: string }>;
    expect(entries.length).toBeGreaterThanOrEqual(1);
    expect(entries.every((e) => e.tenantId === 'tenantB')).toBe(true);
    expect(entries[0]!.actor).toBe('clientB');
    expect(entries[0]!.action).toBe('proof.register');
    await app.close();
  });
});

describe('ZKP-005: Redis config wiring & fail-closed multi-instance check', () => {
  it('wires ZK_REDIS_URL and REDIS_URL fallback and rejects invalid/missing multi-instance URLs', () => {
    const cfg1 = parseConfig({ ...BASE_ENV, ZK_REDIS_URL: 'redis://127.0.0.1:6379' });
    expect(cfg1.redisUrl).toBe('redis://127.0.0.1:6379');

    const cfg2 = parseConfig({ ...BASE_ENV, REDIS_URL: 'rediss://cache.example.com:6380' });
    expect(cfg2.redisUrl).toBe('rediss://cache.example.com:6380');

    expect(() => parseConfig({ ...BASE_ENV, ZK_REDIS_URL: 'http://not-redis' })).toThrow(ConfigError);
    expect(() => parseConfig({ ...BASE_ENV, ZK_MULTI_INSTANCE: 'true' })).toThrow(ConfigError);

    const stores = createBackingStores(
      cfg1,
      () => new (RedisMock as unknown as new () => import('ioredis').Redis)(),
    );
    expect(stores.nonces).toBeInstanceOf(RedisNonceStore);
    expect(stores.idempotencyStore).toBeInstanceOf(RedisIdempotencyStore);
  });
});

describe('ZKP-002, ZKP-011, ZKP-013, ZKP-018: predicate, nonce capacity, BN254 bounds, RFC 3339', () => {
  it('rejects merkle-inclusion when isZero !== 1 at API layer, enforces BN254 < r, and enforces strict RFC 3339', async () => {
    const app = await buildServer({
      config: parseConfig(BASE_ENV),
      engine: makeFakeEngine(),
      registryRead: null,
      registryWrite: null,
      secrets: new EnvSecretStore(BASE_ENV.ZK_API_KEYS!),
      nonces: new NonceStore(),
      idempotencyStore: new InMemoryIdempotencyStore(),
      audit: new AuditLog(),
      metrics: new Metrics(),
      clock: { nowMs: () => Date.now() },
      tracer: new NoopTracer(),
    });
    await app.ready();

    // ZKP-002: isZero = 0 rejected with 428 UNVERIFIED
    const merkleZero = { circuitId: 'merkle-inclusion', proof: VALID_PROOF, publicInputs: ['123', '0'] };
    const rMerkle = await app.inject({
      method: 'POST',
      url: '/v1/proofs/verify',
      headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/verify', '', merkleZero),
      payload: merkleZero,
    });
    expect(rMerkle.statusCode).toBe(428);

    // ZKP-013: r-1 accepted, r and r+1 rejected (422), protocol/curve accepted
    const rMinus1 = (BN254_SCALAR_FIELD_ORDER - 1n).toString();
    const okMeta = {
      circuitId: 'poseidon-preimage',
      proof: { ...VALID_PROOF, protocol: 'groth16', curve: 'bn128' },
      publicInputs: [rMinus1],
    };
    const rOk = await app.inject({
      method: 'POST',
      url: '/v1/proofs/verify',
      headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/verify', '', okMeta),
      payload: okMeta,
    });
    expect(rOk.statusCode).toBe(200);

    for (const badVal of [BN254_SCALAR_FIELD_ORDER.toString(), (BN254_SCALAR_FIELD_ORDER + 1n).toString()]) {
      const badBody = { circuitId: 'poseidon-preimage', proof: VALID_PROOF, publicInputs: [badVal] };
      const rBad = await app.inject({
        method: 'POST',
        url: '/v1/proofs/verify',
        headers: signHeaders('clientA', SECRET_A, 'POST', '/v1/proofs/verify', '', badBody),
        payload: badBody,
      });
      expect(rBad.statusCode).toBe(422);
    }

    // ZKP-018: Non-RFC3339 timestamp rejected
    const badTsHeaders = signHeaders('clientA', SECRET_A, 'GET', '/v1/circuits');
    badTsHeaders['x-zk-timestamp'] = '2026';
    const rTs = await app.inject({ method: 'GET', url: '/v1/circuits', headers: badTsHeaders });
    expect(rTs.statusCode).toBe(401);
    await app.close();
  });

  it('ZKP-011: NonceStore fails closed at cap rather than evicting unexpired nonces', async () => {
    const store = new NonceStore(Date.now, 3);
    const now = 1_000_000;
    expect(await store.consume('c1', 'n1', 60_000, now)).toBe(true);
    expect(await store.consume('c1', 'n2', 60_000, now)).toBe(true);
    expect(await store.consume('c1', 'n3', 60_000, now)).toBe(true);
    // At capacity with all 3 unexpired: must fail closed (false), NOT evict n1
    expect(await store.consume('c1', 'n4', 60_000, now + 100)).toBe(false);
    expect(await store.consume('c1', 'n1', 60_000, now + 100)).toBe(false);
    // Once expired, n4 succeeds
    expect(await store.consume('c1', 'n4', 60_000, now + 60_001)).toBe(true);
  });
});
