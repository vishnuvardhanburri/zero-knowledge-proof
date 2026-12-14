#!/usr/bin/env node
/**
 * Machine-enforced OSV/npm dependency exception register validator (ZKP-008).
 * Fails with non-zero exit if any exception is expired, missing required fields,
 * or out of sync with `osv-scanner.toml`.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = process.cwd();
const reg = JSON.parse(readFileSync(resolve(root, 'osv-exceptions.json'), 'utf8'));
const toml = readFileSync(resolve(root, 'osv-scanner.toml'), 'utf8');

if (!Array.isArray(reg.exceptions) || reg.exceptions.length === 0) {
  console.error('osv-exceptions.json must contain a non-empty exceptions array');
  process.exit(1);
}

const nowMs = Date.now();
const knownIds = new Set();
let failed = false;

for (const ex of reg.exceptions) {
  for (const field of ['id', 'packagePath', 'severity', 'reachability', 'mitigation', 'owner', 'expiresAt']) {
    if (!ex[field] || typeof ex[field] !== 'string') {
      console.error(`exception ${ex.id || '(unknown)'} missing required field: ${field}`);
      failed = true;
    }
  }
  const expMs = Date.parse(`${ex.expiresAt}T23:59:59Z`);
  if (!Number.isFinite(expMs)) {
    console.error(`exception ${ex.id} has invalid expiresAt: ${ex.expiresAt}`);
    failed = true;
  } else if (nowMs > expMs) {
    console.error(`EXPIRED dependency exception ${ex.id} (expired ${ex.expiresAt}, owner ${ex.owner})`);
    failed = true;
  }
  knownIds.add(ex.id);
  for (const a of ex.aliases ?? []) knownIds.add(a);
}

for (const match of toml.matchAll(/^\s*id\s*=\s*"([^"]+)"/gm)) {
  const id = match[1];
  if (!knownIds.has(id)) {
    console.error(`osv-scanner.toml id "${id}" is not registered in osv-exceptions.json`);
    failed = true;
  }
}

if (failed) process.exit(1);
console.log(`[osv-exceptions] ${reg.exceptions.length} exception entries valid and unexpired`);
