/**
 * Verification (ADR-0008: Groth16 / BN254).
 *
 * `verify` checks a proof against the circuit's certified verification key
 * (loaded from the integrity-checked artifact directory) and the public
 * signals that were proven. It also binds the outcome in a {@link TaskRecord}.
 */

import * as snarkjs from 'snarkjs';
import type { Fr, Groth16Proof } from '@zkpe/proof-format';
import { assertSecureVerificationKey } from '@zkpe/circuit-lib';
import type { Circuit } from './circuit.js';
import type { TaskRecord } from './task.js';
import { hashTaskInputs, runTask } from './task.js';

/** Result of a verification attempt. */
export interface VerifyResult {
  /** True when the proof is valid for the given public signals and vk. */
  valid: boolean;
  task: TaskRecord;
}

/**
 * Circuit-specific semantic predicate enforcement (ZKP-002):
 * For `merkle-inclusion`, publicSignals = [rootPub, isZero].
 * Both the circuit AND downstream verifiers must require isZero === '1'.
 */
function satisfiesCircuitPredicate(circuitId: string, publicSignals: readonly Fr[]): boolean {
  if (circuitId === 'merkle-inclusion') {
    return publicSignals.length === 2 && publicSignals[1] === '1';
  }
  return true;
}

/**
 * Verify `proof` against `publicSignals` using the circuit's certified vk.
 * `publicSignals` must be the exact canonical list the proof was generated
 * for (snarkjs fullProve output).
 */
export async function verify(
  circuit: Circuit,
  publicSignals: readonly Fr[],
  proof: Groth16Proof,
): Promise<VerifyResult> {
  const vk = circuit.verificationKey;
  assertSecureVerificationKey(vk, `${circuit.def.id} verification key`);

  const inputHash = hashTaskInputs({
    circuitId: circuit.def.id,
    publicSignals,
    proof,
  });

  const { result, task } = await runTask('verify', circuit, inputHash, async () => {
    if (!satisfiesCircuitPredicate(circuit.def.id, publicSignals)) {
      return false;
    }
    return snarkjs.groth16.verify(vk, [...publicSignals], proof);
  });

  if (task.status === 'failed') {
    throw new Error(`verify failed: ${task.error}`);
  }

  return { valid: result as boolean, task };
}
