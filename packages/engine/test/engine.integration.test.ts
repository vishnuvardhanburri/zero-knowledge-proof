/**
 * Integration tests: `Circuit` handle, prover, verifier, and dev key
 * management against the certified circuit-lib artifacts.
 *
 * These run only when `packages/circuit-lib/build/` contains certified
 * artifacts (`npm run build:circuits -w @zkpe/circuit-lib` first); otherwise
 * they skip so unit-only CI stays green.
 */

import { describe, expect, it } from 'vitest';
import { buildPoseidonReference } from 'circomlibjs';
import { artifactsExist, getCircuitDefinition } from '@zkpe/circuit-lib';
import { Circuit } from '../src/circuit.js';
import { InputValidationError } from '../src/inputs.js';
import { verifyDevPtau } from '../src/keys.js';
import { prove } from '../src/prover.js';
import { verify } from '../src/verifier.js';

const artifactsReady = [getCircuitDefinition('poseidon-preimage'), getCircuitDefinition('merkle-inclusion')]
  .every(artifactsExist);

describe.skipIf(!artifactsReady)('engine integration (certified artifacts)', () => {
  it('loads circuits with intact manifests (Security T1)', async () => {
    const circuit = await Circuit.load('poseidon-preimage');
    expect(circuit.label).toBe('poseidon-preimage@1.0.0');
    expect(circuit.manifest.circuitId).toBe('poseidon-preimage');
    expect(circuit.artifactsReady).toBe(true);
    const hashes = await circuit.artifactHashes();
    expect(circuit.manifest.artifacts.r1cs).toBe(hashes.r1cs);
    expect(circuit.verificationKey.nPublic).toBe(1);
  });

  it('poseidon-preimage: prove, verify, oracle match, tamper negative', async () => {
    const circuit = await Circuit.load('poseidon-preimage');
    const { proof, publicSignals, task } = await prove(circuit, {
      preimage: ['123456789', '987654321'],
    });
    expect(task.status).toBe('ok');
    expect(task.kind).toBe('prove');
    expect(task.inputHash).toMatch(/^0x[0-9a-f]{64}$/);

    const oracle = await buildPoseidonReference();
    const expected = oracle.F.toString(oracle([123456789n, 987654321n]));
    expect(publicSignals).toEqual([expected]);

    const { valid } = await verify(circuit, publicSignals, proof);
    expect(valid).toBe(true);

    const tampered = structuredClone(proof);
    tampered.pi_c[1] = (BigInt(tampered.pi_c[1]) + 1n).toString();
    const { valid: badValid } = await verify(circuit, publicSignals, tampered);
    expect(badValid).toBe(false);
  });

  it('poseidon-preimage: invalid inputs are rejected before proving', async () => {
    const circuit = await Circuit.load('poseidon-preimage');
    await expect(prove(circuit, { preimage: ['1'] })).rejects.toThrow(InputValidationError);
    await expect(prove(circuit, { preimage: ['bad', '2'] })).rejects.toThrow(InputValidationError);
  });

  it('merkle-inclusion: prove membership with public root binding', async () => {
    const circuit = await Circuit.load('merkle-inclusion');
    const p = await buildPoseidonReference();
    const leaves = [] as bigint[];
    for (let i = 0; i < 16; i++) leaves.push(BigInt(p.F.toString(p([BigInt(i), 7n]))));
    const levels: bigint[][] = [leaves];
    while (levels[levels.length - 1]!.length > 1) {
      const prev = levels[levels.length - 1]!;
      const next = [] as bigint[];
      for (let i = 0; i < prev.length; i += 2) next.push(BigInt(p.F.toString(p([prev[i]!, prev[i + 1]!]))));
      levels.push(next);
    }
    const index = 5;
    const pathBits: number[] = [];
    const siblings: string[] = [];
    let cur = leaves[index]!;
    for (let i = 0; i < 4; i++) {
      const pos = index >> i;
      const arr = levels[i]!;
      const sibling = (pos & 1) === 1 ? arr[pos - 1]! : arr[pos + 1]!;
      pathBits.push(pos & 1);
      siblings.push(sibling.toString());
      const [l, r] = (pos & 1) === 1 ? [sibling, cur] : [cur, sibling];
      cur = BigInt(p.F.toString(p([l, r])));
    }
    const root = levels[4]![0]!;

    const { proof, publicSignals } = await prove(circuit, {
      root: root.toString(),
      leaf: leaves[index]!.toString(),
      siblings,
      pathBits,
    });
    expect(publicSignals[0]).toBe(root.toString());
    expect(publicSignals[1]).toBe('1');

    const { valid } = await verify(circuit, publicSignals, proof);
    expect(valid).toBe(true);

    // ZKP-002: Non-member proof generation must fail in-circuit (isZero === 1).
    await expect(
      prove(circuit, {
        root: (root + 1n).toString(),
        leaf: leaves[index]!.toString(),
        siblings,
        pathBits,
      }),
    ).rejects.toThrow();

    // ZKP-002: Engine verifier also rejects any publicSignals where isZero !== '1'.
    const { valid: zeroFlagValid } = await verify(circuit, [root.toString(), '0'], proof);
    expect(zeroFlagValid).toBe(false);
  });

  it('verifies the deterministic dev PTau checksum', async () => {
    const ptau = await verifyDevPtau();
    expect(ptau).toMatch(/ptau16_dev\.ptau$/);
  });

  it('verify rejects malformed proof objects', async () => {
    const circuit = await Circuit.load('poseidon-preimage');
    const { proof, publicSignals } = await prove(circuit, { preimage: ['1', '2'] });
    await expect(verify(circuit, publicSignals, { ...proof, pi_a: undefined as never })).rejects.toThrow();
  });

  it('ZKP-001 regression: rejects Phase-0 gamma==delta keys and forged proofs', async () => {
    const { readFileSync } = await import('node:fs');
    const { join } = await import('node:path');
    const snarkjs = await import('snarkjs');
    const { buildBn128 } = await import('ffjavascript');
    const { assertSecureVerificationKey } = await import('@zkpe/circuit-lib');

    const oldVkPath = join(
      process.cwd(),
      '..',
      'circuit-lib',
      'test',
      'fixtures',
      'compromised-phase0',
      'poseidon-preimage.vkey.json',
    );
    const oldVk = JSON.parse(readFileSync(oldVkPath, 'utf8'));
    expect(() => assertSecureVerificationKey(oldVk, 'old Phase-0 key')).toThrow(/gamma_2 == vk_delta_2/);

    const curve = await buildBn128();
    try {
      const G1 = curve.G1;
      const parseG1 = (arr: string[]) => G1.fromObject(arr.map((s) => BigInt(s)));
      const fmtG1 = (p: unknown) => G1.toObject(G1.toAffine(p)).map((x: bigint) => x.toString());

      const arbitraryDigest = 12345678901234567890n;
      const vkX = G1.add(parseG1(oldVk.IC[0]), G1.timesScalar(parseG1(oldVk.IC[1]), arbitraryDigest));
      const forged = {
        pi_a: oldVk.vk_alpha_1,
        pi_b: oldVk.vk_beta_2,
        pi_c: fmtG1(G1.neg(vkX)),
        protocol: 'groth16',
        curve: 'bn128',
      };

      // Old compromised Phase-0 key accepted the forged proof:
      expect(await snarkjs.groth16.verify(oldVk, [arbitraryDigest.toString()], forged as never)).toBe(true);

      // Replacement Phase-2 key MUST reject the same forged proof:
      const circuit = await Circuit.load('poseidon-preimage');
      assertSecureVerificationKey(circuit.verificationKey, 'replacement key');
      const { valid } = await verify(circuit, [arbitraryDigest.toString()], forged as never);
      expect(valid).toBe(false);
    } finally {
      await curve.terminate();
    }
  });
});
