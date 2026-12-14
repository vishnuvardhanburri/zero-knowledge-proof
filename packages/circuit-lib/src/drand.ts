/**
 * Official drand time-to-round mapping and quicknet BLS12-381 beacon verification.
 *
 * Per drand specification:
 *   R(t) = floor((t - genesisTime) / period) + 1
 *   quicknet scheme: bls-unchained-g1-rfc9380 (G1 signatures, G2 public key)
 */

import { createHash } from 'node:crypto';
import { bls12_381 } from '@noble/curves/bls12-381';

const DRAND_QUICKNET_DST = 'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_';

export interface DrandChainSpec {
  readonly name: string;
  readonly chainHash: string;
  readonly genesisTime: number;
  readonly period: number;
  readonly publicKeyHex: string;
}

export const DRAND_QUICKNET: DrandChainSpec = {
  name: 'quicknet',
  chainHash: '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',
  genesisTime: 1692803367,
  period: 3,
  publicKeyHex:
    '83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a',
};

/**
 * Compute the drand round active at `timestampSec` using the official formula:
 * `floor((t - genesisTime) / period) + 1`.
 */
export function drandRoundAt(timestampSec: number, chain: DrandChainSpec = DRAND_QUICKNET): number {
  if (!Number.isFinite(timestampSec) || !Number.isInteger(timestampSec)) {
    throw new RangeError(`timestampSec must be a finite integer, got ${timestampSec}`);
  }
  if (timestampSec < chain.genesisTime) {
    throw new RangeError(
      `timestampSec (${timestampSec}) precedes chain genesis (${chain.genesisTime})`,
    );
  }
  return Math.floor((timestampSec - chain.genesisTime) / chain.period) + 1;
}

/**
 * Compute the unix timestamp (in seconds) at which `round` starts.
 */
export function drandRoundTime(round: number, chain: DrandChainSpec = DRAND_QUICKNET): number {
  if (!Number.isInteger(round) || round < 1) {
    throw new RangeError(`round must be an integer >= 1, got ${round}`);
  }
  return chain.genesisTime + (round - 1) * chain.period;
}

export interface DrandBeaconRecord {
  round: number;
  randomness: string;
  signature: string;
  chainHash?: string;
}

/**
 * Validate a drand quicknet beacon JSON payload against the committed round, chain hash,
 * `sha256(signature) === randomness`, and the official BLS12-381 public key pairing.
 */
export function validateDrandBeaconPayload(
  payload: DrandBeaconRecord,
  expectedRound: number,
  expectedChainHash: string = DRAND_QUICKNET.chainHash,
  expectedPublicKeyHex: string = DRAND_QUICKNET.publicKeyHex,
): { round: number; randomness: string; signature: string } {
  if (payload.chainHash && payload.chainHash.toLowerCase() !== expectedChainHash.toLowerCase()) {
    throw new Error(
      `drand chain hash mismatch: expected ${expectedChainHash}, got ${payload.chainHash}`,
    );
  }
  if (!Number.isInteger(payload.round) || payload.round < 1 || payload.round !== expectedRound) {
    throw new Error(`drand round mismatch: expected ${expectedRound}, got ${payload.round}`);
  }
  const randomness = payload.randomness.toLowerCase();
  const signature = payload.signature.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(randomness)) {
    throw new Error('drand randomness must be 64 lowercase hex characters');
  }
  if (!/^[0-9a-f]{96}$/.test(signature)) {
    throw new Error('drand quicknet signature must be 48 bytes (96 hex characters)');
  }
  const expectedRandomness = createHash('sha256')
    .update(Buffer.from(signature, 'hex'))
    .digest('hex');
  if (expectedRandomness !== randomness) {
    throw new Error(
      `drand randomness does not equal sha256(signature): expected ${expectedRandomness}, got ${randomness}`,
    );
  }

  // Verify BLS12-381 pairing: e(sig_G1, G2) == e(H_G1(sha256(uint64_be(round))), pk_G2)
  const roundBuf = Buffer.alloc(8);
  roundBuf.writeBigUInt64BE(BigInt(payload.round));
  const msgHash = createHash('sha256').update(roundBuf).digest();

  const sigPoint = bls12_381.G1.ProjectivePoint.fromHex(signature);
  sigPoint.assertValidity();
  if (sigPoint.equals(bls12_381.G1.ProjectivePoint.ZERO)) {
    throw new Error('drand BLS12-381 signature point cannot be identity');
  }
  const pkPoint = bls12_381.G2.ProjectivePoint.fromHex(expectedPublicKeyHex);
  pkPoint.assertValidity();

  const h2cPoint = bls12_381.G1.hashToCurve(msgHash, { DST: DRAND_QUICKNET_DST });
  const msgPoint = bls12_381.G1.ProjectivePoint.fromAffine(h2cPoint.toAffine());
  const lhs = bls12_381.pairing(sigPoint, bls12_381.G2.ProjectivePoint.BASE);
  const rhs = bls12_381.pairing(msgPoint, pkPoint);
  if (!bls12_381.fields.Fp12.eql(lhs, rhs)) {
    throw new Error('drand BLS12-381 signature verification failed');
  }

  return { round: payload.round, randomness, signature };
}
