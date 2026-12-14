/**
 * Dev key generation + Phase-2 contribution + manifest certification for all circuits.
 *
 * SECURITY (ZKP-001): Never ship a Phase-0 `groth16 setup` zkey! Phase-0 leaves
 * `vk_gamma_2 == vk_delta_2`, which allows arbitrary proof forgery without a
 * witness. This script ALWAYS executes:
 *   1. `snarkjs groth16 setup <r1cs> <ptau> <zkey_0000>`  — Phase-0 init
 *   2. `snarkjs zkey contribute <zkey_0000> <zkey_0001>` — CSPRNG entropy (never logged)
 *   3. `snarkjs zkey beacon <zkey_0001> <zkey>`           — Phase-2 public beacon
 *   4. `snarkjs zkey verify <r1cs> <ptau> <zkey>`         — verify full transcript
 *   5. `snarkjs zkey export verificationkey`              — export vkey + assert gamma != delta
 *   6. Certify via `buildManifest` → `build/<base>.manifest.json`.
 *
 * DEV-ONLY key material: never label or use these keys as production ceremony keys.
 * For production, use `scripts/ceremony.mjs` + `reports/remediation/production-ceremony-runbook.md`.
 *
 * Requires `npm run build` first (imports `dist/index.js`).
 * Usage: `node scripts/keygen.mjs [circuitId...]` (default: all)
 */

import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createRequire } from 'node:module';
import {
  assertSecureVerificationKey,
  buildManifest,
  getCircuitDefinition,
  listCircuitIds,
  loadArtifactHashes,
  sha256File,
} from '../dist/index.js';
import { BUILD_DIR, PTAU_FILE, PTAU_SUMS, log, run } from './common.mjs';

const DEV_PHASE2_BEACON = '223f5dd7941ef5e1b9652e67288d5bb5c75cfed9db02bb6f3c6dfb64989f282a';

function snarkjsCli() {
  const require = createRequire(import.meta.url);
  const main = require.resolve('snarkjs');
  return join(dirname(main), 'cli.cjs');
}

function snarkjs(args) {
  return run(process.execPath, [snarkjsCli(), ...args], { cwd: BUILD_DIR });
}

async function assertPtauFresh() {
  if (!existsSync(PTAU_FILE)) {
    throw new Error('dev PTau missing — run `npm run build:ptau -w @zkpe/circuit-lib` first');
  }
  if (!existsSync(PTAU_SUMS)) {
    throw new Error('dev PTau not certified — run `npm run build:ptau -w @zkpe/circuit-lib` first');
  }
  const recorded = readFileSync(PTAU_SUMS, 'utf8').trim();
  const actual = (await sha256File(PTAU_FILE)).replace(/^0x/, '');
  if (actual !== recorded) {
    throw new Error(`dev PTau digest mismatch (recorded ${recorded}, got ${actual})`);
  }
}

const requested = process.argv.slice(2);
const targets = requested.length > 0 ? requested : listCircuitIds();

await assertPtauFresh();

for (const id of targets) {
  const def = getCircuitDefinition(id);
  const r1cs = join(BUILD_DIR, `${def.artifactBase}.r1cs`);
  const wasm = join(BUILD_DIR, `${def.artifactBase}_js`, `${def.artifactBase}.wasm`);
  const zkey0 = join(BUILD_DIR, `${def.artifactBase}_0000.zkey`);
  const zkey1 = join(BUILD_DIR, `${def.artifactBase}_0001.zkey`);
  const zkey = join(BUILD_DIR, `${def.artifactBase}.zkey`);
  const vk = join(BUILD_DIR, `${def.artifactBase}.vkey.json`);
  if (!existsSync(r1cs) || !existsSync(wasm)) {
    throw new Error(`artifacts for ${id} not built — run \`npm run build:circuits\` first`);
  }

  log(`${id}: groth16 setup (Phase-0 init, dev-only)`);
  snarkjs(['groth16', 'setup', r1cs, PTAU_FILE, zkey0]);
  log(`${id}: phase-2 contribution (CSPRNG entropy)`);
  const entropy = randomBytes(32).toString('hex');
  snarkjs(['zkey', 'contribute', zkey0, zkey1, '--name=zkpe-dev-contrib-1', '-v', `-e=${entropy}`]);
  log(`${id}: phase-2 beacon`);
  snarkjs(['zkey', 'beacon', zkey1, zkey, DEV_PHASE2_BEACON, '10', '-n=zkpe-dev-beacon']);
  log(`${id}: verifying zkey against r1cs + ptau`);
  snarkjs(['zkey', 'verify', r1cs, PTAU_FILE, zkey]);
  rmSync(zkey0, { force: true });
  rmSync(zkey1, { force: true });

  log(`${id}: export verification key`);
  snarkjs(['zkey', 'export', 'verificationkey', zkey, vk]);
  assertSecureVerificationKey(JSON.parse(readFileSync(vk, 'utf8')), `${id} exported vk`);

  const hashes = await loadArtifactHashes(def);
  const manifest = buildManifest(def, hashes);
  writeFileSync(
    join(BUILD_DIR, `${def.artifactBase}.manifest.json`),
    JSON.stringify(manifest, null, 2) + '\n',
  );
  log(
    `${id}: certified manifest — vkHash ${manifest.artifacts.vk.vkHash.slice(0, 18)}… ` +
      `manifestHash ${manifest.manifestHash.slice(0, 18)}…`,
  );
}

log('keygen + certification complete');
