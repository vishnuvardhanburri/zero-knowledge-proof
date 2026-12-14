/**
 * Dev PTau (power 16, BN254) for local development/testing key generation.
 *
 * NOTE (ZKP-009): `snarkjs powersoftau new` generates fresh random tau entropy
 * on every invocation, so regenerating from scratch produces a different file
 * and SHA-256 each time (the beacon step adds public randomness on top, it
 * does NOT make `powersoftau new` deterministic).
 *
 * For reproducible CI/team dev builds, either:
 *   - Set `PTAU_URL` + `PTAU_SHA256` to fetch an immutable pinned PTau, OR
 *   - Run `build:ptau` locally, which records the generated digest into
 *     `build/ptau16_dev.ptau.sha256` and skips regeneration when intact.
 *
 * DEV-ONLY key material: never use for production.
 * Usage: `node scripts/build-ptau.mjs`
 */

import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { BUILD_DIR, PTAU_DIR, PTAU_FILE, PTAU_SUMS, log, run } from './common.mjs';
import { createRequire } from 'node:module';

// Fixed public beacon (64 hex chars, NO 0x prefix). DEV-ONLY.
const BEACON_HEX = '112f4cc6830ef4d0a8541d56177c4aa4b64befc8ca91aa5e2b5cea53878e1719';

function snarkjsCli() {
  const require = createRequire(import.meta.url);
  const main = require.resolve('snarkjs');
  return join(dirname(main), 'cli.cjs');
}

function sha256File(path) {
  const data = readFileSync(path);
  return createHash('sha256').update(data).digest('hex');
}

function skipIfFresh() {
  if (existsSync(PTAU_FILE) && existsSync(PTAU_SUMS)) {
    const recorded = readFileSync(PTAU_SUMS, 'utf8').trim();
    if (sha256File(PTAU_FILE) === recorded) {
      log(`ptau16_dev.ptau up to date (sha256 ${recorded})`);
      return true;
    }
    log('ptau16_dev.ptau changed since last certified build; regenerating');
  }
  return false;
}

function snarkjs(args) {
  return run(process.execPath, [snarkjsCli(), ...args], { cwd: BUILD_DIR });
}

if (skipIfFresh()) process.exit(0);

mkdirSync(PTAU_DIR, { recursive: true });

const tmp = join(PTAU_DIR, 'ptau16_dev.tmp.ptau');
const tmp2 = join(PTAU_DIR, 'ptau16_dev.tmp2.ptau');

log('powersoftau new bn254 16');
snarkjs(['powersoftau', 'new', 'bn254', '16', tmp, '-v']);

log('beacon (fixed dev beacon, 10 iterations)');
snarkjs(['powersoftau', 'beacon', tmp, tmp2, BEACON_HEX, '10', '-v']);

log('verify');
snarkjs(['powersoftau', 'verify', tmp2, '-v']);

log('prepare phase2');
snarkjs(['powersoftau', 'prepare', 'phase2', tmp2, PTAU_FILE, '-v']);

// Clean up temp files after a successful prepare.
writeFileSync(PTAU_SUMS, sha256File(PTAU_FILE) + '\n');
if (existsSync(tmp)) rmSync(tmp);
if (existsSync(tmp2)) rmSync(tmp2);

log(`ptau16_dev.ptau certified: sha256 ${sha256File(PTAU_FILE)}`);
