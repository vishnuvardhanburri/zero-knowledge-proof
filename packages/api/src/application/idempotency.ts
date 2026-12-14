/**
 * Idempotency policy (§7): client-supplied Idempotency-Key deduplicated via a
 * hashed key + payload fingerprint. Key hashes only — never raw keys stored.
 */

import { randomUUID } from 'node:crypto';
import type { IdempotencyRecord } from '../domain/entities.js';
import { DomainError } from '../domain/errors.js';
import type { IdempotencyStorePort } from '../domain/ports.js';
import { canonicalJson, sha256Hex } from './auth.js';

const LOCK_TTL_MS = 30_000;
const LOCK_WAIT_TIMEOUT_MS = 30_000;
const LOCK_POLL_INTERVAL_MS = 15;

export class IdempotencyPolicy {
  /** Per-key in-flight serialization (single-process TOCTOU guard). */
  private readonly inflight = new Map<string, Promise<unknown>>();

  constructor(
    private readonly storePort: IdempotencyStorePort,
    private readonly ttlMs: number,
  ) {}

  /** Scope idempotency key hash by tenantId to prevent cross-tenant collisions (ZKP-004). */
  keyHash(key: string, tenantId = 'default'): string {
    return sha256Hex(`${tenantId}:${key}`);
  }

  payloadHash(payload: unknown): string {
    return sha256Hex(canonicalJson(payload));
  }

  /** Serializes `fn` per key — replay/register/store become a critical section. */
  async exclusive<T>(keyHash: string, fn: () => Promise<T>): Promise<T> {
    const prior = this.inflight.get(keyHash) ?? Promise.resolve();
    const runLocal = async (): Promise<T> => {
      if (!this.storePort.acquireLock || !this.storePort.releaseLock) {
        return fn();
      }
      const ownerToken = randomUUID();
      const deadline = Date.now() + LOCK_WAIT_TIMEOUT_MS;
      while (!(await this.storePort.acquireLock(keyHash, ownerToken, LOCK_TTL_MS))) {
        if (Date.now() >= deadline) {
          throw new DomainError('OUT-OF-SERVICE', { detail: 'idempotency lock acquisition timed out' });
        }
        await new Promise((r) => setTimeout(r, LOCK_POLL_INTERVAL_MS));
      }
      try {
        return await fn();
      } finally {
        await this.storePort.releaseLock(keyHash, ownerToken).catch(() => {});
      }
    };
    const run = prior.then(runLocal, runLocal).finally(() => {
      if (this.inflight.get(keyHash) === run) this.inflight.delete(keyHash);
    });
    this.inflight.set(keyHash, run);
    return run;
  }

  /** Returns the stored record on a matching replay; throws 409 on mismatch. */
  async replay(keyHash: string, payloadHash: string): Promise<IdempotencyRecord | null> {
    const existing = await this.storePort.get(keyHash);
    if (!existing) return null;
    if (existing.payloadHash !== payloadHash) {
      throw new DomainError('STATE-CONFLICT', { detail: 'Idempotency-Key was already used with a different payload' });
    }
    return existing;
  }

  async store(keyHash: string, payloadHash: string, result: unknown): Promise<void> {
    await this.storePort.put(
      keyHash,
      { payloadHash, result, at: new Date().toISOString() },
      this.ttlMs,
    );
  }
}