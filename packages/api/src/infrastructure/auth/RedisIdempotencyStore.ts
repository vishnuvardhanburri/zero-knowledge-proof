import type { Redis } from 'ioredis';
import type { IdempotencyRecord } from '../../domain/entities.js';
import type { IdempotencyStorePort } from '../../domain/ports.js';

const RELEASE_LOCK_LUA = `
if redis.call("get", KEYS[1]) == ARGV[1] then
  return redis.call("del", KEYS[1])
else
  return 0
end
`;

export class RedisIdempotencyStore implements IdempotencyStorePort {
  constructor(private readonly redis: Redis, private readonly prefix = 'idemp:') {}

  async get(keyHash: string): Promise<IdempotencyRecord | null> {
    const data = await this.redis.get(`${this.prefix}${keyHash}`);
    if (!data) return null;
    try {
      return JSON.parse(data) as IdempotencyRecord;
    } catch {
      return null;
    }
  }

  async put(keyHash: string, record: IdempotencyRecord, ttlMs: number): Promise<void> {
    await this.redis.set(
      `${this.prefix}${keyHash}`,
      JSON.stringify(record),
      'PX',
      ttlMs
    );
  }

  async acquireLock(keyHash: string, ownerToken: string, ttlMs: number): Promise<boolean> {
    const result = await this.redis.set(`${this.prefix}lock:${keyHash}`, ownerToken, 'PX', ttlMs, 'NX');
    return result === 'OK';
  }

  async releaseLock(keyHash: string, ownerToken: string): Promise<void> {
    await this.redis.eval(RELEASE_LOCK_LUA, 1, `${this.prefix}lock:${keyHash}`, ownerToken);
  }
}
