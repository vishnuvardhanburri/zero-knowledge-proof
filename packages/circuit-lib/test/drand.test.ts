import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  DRAND_QUICKNET,
  drandRoundAt,
  drandRoundTime,
  validateDrandBeaconPayload,
} from '../src/drand.js';

// Real League of Entropy drand quicknet round 1 beacon
const REAL_ROUND_1 = {
  round: 1,
  randomness: '1466a6cd24e327188770752f6134001c64d6efcc590ccc26b721611ad96f165a',
  signature:
    'b55e7cb2d5c613ee0b2e28d6750aabbb78c39dcc96bd9d38c2c2e12198df95571de8e8e402a0cc48871c7089a2b3af4b',
};

describe('drand quicknet round selection & BLS12-381 verification', () => {
  const g = DRAND_QUICKNET.genesisTime;
  const p = DRAND_QUICKNET.period;

  it('matches official floor((t - genesis) / period) + 1 at boundaries', () => {
    expect(drandRoundAt(g)).toBe(1);
    expect(drandRoundAt(g + 1)).toBe(1);
    expect(drandRoundAt(g + p - 1)).toBe(1); // 1 second before round 2 boundary
    expect(drandRoundAt(g + p)).toBe(2); // exactly on round 2 boundary
    expect(drandRoundAt(g + p + 1)).toBe(2); // 1 second after round 2 boundary
    expect(drandRoundAt(g + 2 * p - 1)).toBe(2); // 1 second before round 3 boundary
    expect(drandRoundAt(g + 2 * p)).toBe(3); // exactly on round 3 boundary
  });

  it('inverts cleanly with drandRoundTime', () => {
    for (const r of [1, 2, 100, 1_000_000]) {
      const t = drandRoundTime(r);
      expect(drandRoundAt(t - 1 < g ? g : t - 1)).toBe(r === 1 ? 1 : r - 1);
      expect(drandRoundAt(t)).toBe(r);
      expect(drandRoundAt(t + 1)).toBe(r);
    }
  });

  it('rejects timestamps before genesis', () => {
    expect(() => drandRoundAt(g - 1)).toThrow(RangeError);
  });

  it('accepts a genuine drand quicknet BLS12-381 beacon', () => {
    expect(
      validateDrandBeaconPayload(
        { ...REAL_ROUND_1, chainHash: DRAND_QUICKNET.chainHash },
        1,
      ),
    ).toEqual(REAL_ROUND_1);
  });

  it('rejects fabricated or altered beacon payloads', () => {
    // 1. Fabricated signature with matching sha256(signature) == randomness
    const fakeSig = 'b'.repeat(96);
    const fakeRand = createHash('sha256').update(Buffer.from(fakeSig, 'hex')).digest('hex');
    expect(() =>
      validateDrandBeaconPayload({ round: 1, signature: fakeSig, randomness: fakeRand }, 1),
    ).toThrow();

    // 2. Valid round-1 signature claimed as round 2 (committed round mismatch & BLS mismatch)
    expect(() => validateDrandBeaconPayload({ ...REAL_ROUND_1, round: 2 }, 2)).toThrow(
      /BLS12-381 signature verification failed/,
    );
    expect(() => validateDrandBeaconPayload(REAL_ROUND_1, 2)).toThrow(/round mismatch/);

    // 3. Wrong chain hash
    expect(() =>
      validateDrandBeaconPayload({ ...REAL_ROUND_1, chainHash: '00'.repeat(32) }, 1),
    ).toThrow(/chain hash mismatch/);

    // 4. Randomness inconsistent with signature
    expect(() =>
      validateDrandBeaconPayload({ ...REAL_ROUND_1, randomness: '00'.repeat(32) }, 1),
    ).toThrow(/sha256/);
  });
});
