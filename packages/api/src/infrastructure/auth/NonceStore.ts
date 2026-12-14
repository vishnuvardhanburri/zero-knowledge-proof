/**
 * Nonce store — single-use nonces per client with TTL, bounded memory
 * (ADR-0005 replay protection).
 */

import type { NonceStorePort } from '../../domain/ports.js';

const MAX_ENTRIES_PER_CLIENT = 100_000;
const MAX_CLIENTS = 10_000;

export class NonceStore implements NonceStorePort {
  private readonly byClient = new Map<string, Map<string, number>>();

  constructor(
    private readonly clockMs: () => number = Date.now,
    private readonly maxEntriesPerClient = MAX_ENTRIES_PER_CLIENT,
  ) {}

  async consume(clientId: string, nonce: string, ttlMs: number, nowMs: number): Promise<boolean> {
    let clientNonces = this.byClient.get(clientId);
    if (!clientNonces) {
      if (this.byClient.size >= MAX_CLIENTS) {
        this.pruneAll(nowMs);
        if (this.byClient.size >= MAX_CLIENTS) return false;
      }
      clientNonces = new Map<string, number>();
      this.byClient.set(clientId, clientNonces);
    }

    const existingExp = clientNonces.get(nonce);
    if (existingExp !== undefined) {
      if (existingExp > nowMs) return false;
      clientNonces.delete(nonce);
    }

    // ZKP-011: Prune only expired entries; never evict unexpired nonces.
    if (clientNonces.size >= this.maxEntriesPerClient) {
      for (const [k, exp] of clientNonces) {
        if (exp <= nowMs) clientNonces.delete(k);
      }
      if (clientNonces.size >= this.maxEntriesPerClient) {
        return false; // Fail closed rather than evicting unexpired replay protection
      }
    }

    clientNonces.set(nonce, nowMs + ttlMs);
    return true;
  }

  private pruneAll(nowMs: number): void {
    for (const [clientId, nonces] of this.byClient) {
      for (const [k, exp] of nonces) {
        if (exp <= nowMs) nonces.delete(k);
      }
      if (nonces.size === 0) this.byClient.delete(clientId);
    }
  }
}