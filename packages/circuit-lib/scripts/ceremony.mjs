#!/usr/bin/env node
/**
 * Production Phase-2 Groth16 Ceremony Tooling (ZKP-001).
 *
 * Separate from dev keygen (`keygen.mjs`). Never labels single-party dev keys
 * as production keys.
 *
 * Commands:
 *   1. init       <circuitId> <ptauFile> <outDir>
 *   2. contribute <circuitId> <ptauFile> <inZkey> <outZkey> <contributorName>
 *   3. beacon     <circuitId> <ptauFile> <inZkey> <outZkey> <drandJsonFile> <expectedRound> [iters]
 *   4. verify     <circuitId> <ptauFile> <zkey>
 *   5. export     <circuitId> <ptauFile> <zkey> <outVkey> [outSol]
 *
 * Security properties:
 * - Pinned production Phase-1 PTau SHA-256 (`ppot_0080_12.ptau`).
 * - `contribute` verifies BOTH incoming and outgoing zkeys with `snarkjs zkey verify`.
 * - Entropy is piped over stdin to `snarkjs` (never passed as CLI `-e=...` argv,
 *   never logged, and never written to any transcript).
 * - Machine-verifiable `<circuitId>.ceremony.json` manifest enforces unique
 *   contributor identities and `N >= 3` contributions before `beacon` and `export`.
 * - `beacon` validates drand `quicknet` chain hash, committed round, and `sha256(signature) == randomness`.
 * - `export` invokes `snarkjs zkey verify` itself before exporting `.vkey.json` / `.sol`.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import {
  DRAND_QUICKNET,
  assertSecureVerificationKey,
  getCircuitDefinition,
  validateDrandBeaconPayload,
} from '../dist/index.js';
import { BUILD_DIR, REPO_ROOT, log, run } from './common.mjs';

export const PROD_PTAU = {
  name: 'ppot_0080_12.ptau',
  power: 12,
  url: 'https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_12.ptau',
  sha256: '35e163120e724a60853d0dd76ec54037f7c7b00584392255f71a4341d5a05c50',
};

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function snarkjsCli() {
  const require = createRequire(import.meta.url);
  return join(dirname(require.resolve('snarkjs')), 'cli.cjs');
}

function snarkjs(args, cwd = process.cwd()) {
  return run(process.execPath, [snarkjsCli(), ...args], { cwd });
}

function verifyPinnedPtau(ptauPath) {
  const resolved = resolve(ptauPath);
  if (!existsSync(resolved)) throw new Error(`missing ptau file: ${resolved}`);
  const actual = sha256File(resolved);
  if (actual !== PROD_PTAU.sha256) {
    throw new Error(
      `PTau SHA-256 mismatch for ${resolved}: expected ${PROD_PTAU.sha256} (${PROD_PTAU.name}), got ${actual}`,
    );
  }
  return actual;
}

function gitCommit() {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function circomMeta() {
  try {
    const version = execFileSync('circom', ['--version'], { encoding: 'utf8' }).trim();
    const binPath = execFileSync('which', ['circom'], { encoding: 'utf8' }).trim();
    const binSha256 = existsSync(binPath) ? sha256File(binPath) : 'unknown';
    return { version, binSha256 };
  } catch {
    return { version: 'unknown', binSha256: 'unknown' };
  }
}

function manifestFile(dir, circuitId) {
  return join(dir, `${circuitId}.ceremony.json`);
}

function loadManifest(dir, circuitId) {
  const path = manifestFile(dir, circuitId);
  if (!existsSync(path)) {
    throw new Error(`missing ceremony manifest: ${path} (run 'init' first)`);
  }
  return { path, data: JSON.parse(readFileSync(path, 'utf8')) };
}

function canonicalAttestationBytes(att) {
  return Buffer.from(
    JSON.stringify({
      circuitId: att.circuitId,
      contributor: att.contributor,
      pubKeySha256: att.pubKeySha256,
      inZkeySha256: att.inZkeySha256,
      outZkeySha256: att.outZkeySha256,
      timestamp: att.timestamp,
    }),
    'utf8',
  );
}

function verifyAttestation(entry, expectedCircuitId) {
  if (!entry.attestation) {
    throw new Error(`contribution "${entry.contributor}" missing signed Ed25519 attestation`);
  }
  const att = entry.attestation;
  if (att.circuitId !== expectedCircuitId || att.contributor !== entry.contributor) {
    throw new Error(`attestation metadata mismatch for "${entry.contributor}"`);
  }
  if (att.inZkeySha256 !== entry.inZkeySha256 || att.outZkeySha256 !== entry.outZkeySha256) {
    throw new Error(`attestation zkey hash mismatch for "${entry.contributor}"`);
  }
  const pubKeyObj = createPublicKey(att.pubKeyPem);
  const derSha = createHash('sha256')
    .update(pubKeyObj.export({ type: 'spki', format: 'der' }))
    .digest('hex');
  if (derSha !== att.pubKeySha256) {
    throw new Error(`attestation public key sha256 mismatch for "${entry.contributor}"`);
  }
  const ok = cryptoVerify(null, canonicalAttestationBytes(att), pubKeyObj, Buffer.from(att.signatureHex, 'hex'));
  if (!ok) {
    throw new Error(`invalid Ed25519 attestation signature for "${entry.contributor}"`);
  }
}

function assertMinContributions(manifestData, min = 3, requireAttestations = false, verifyStdout = null) {
  const names = manifestData.contributions.map((c) => c.contributor);
  if (new Set(names).size !== names.length) {
    throw new Error('ceremony manifest contains duplicate contributor identities');
  }
  if (names.length < min) {
    throw new Error(`ceremony requires at least ${min} unique contributions, found ${names.length}`);
  }
  if (requireAttestations) {
    const pubKeys = new Set();
    for (const c of manifestData.contributions) {
      verifyAttestation(c, manifestData.circuitId);
      pubKeys.add(c.attestation.pubKeySha256);
    }
    if (pubKeys.size < min) {
      throw new Error(`ceremony requires at least ${min} distinct Ed25519 operator keys, found ${pubKeys.size}`);
    }
  }
  if (typeof verifyStdout === 'string') {
    const transcriptContribs = verifyStdout.match(/contribution #\d+:/g) ?? [];
    if (transcriptContribs.length < manifestData.contributions.length) {
      throw new Error(
        `transcript reconciliation failed: snarkjs zkey verify reported ${transcriptContribs.length} contributions, manifest claims ${manifestData.contributions.length}`,
      );
    }
  }
}

const [cmd, ...rest] = process.argv.slice(2);

switch (cmd) {
  case 'init': {
    const [circuitId, ptauPath, outDir] = rest;
    if (!circuitId || !ptauPath || !outDir) {
      throw new Error('usage: ceremony.mjs init <circuitId> <ptauFile> <outDir>');
    }
    const def = getCircuitDefinition(circuitId);
    const ptauSha256 = verifyPinnedPtau(ptauPath);
    const r1cs = join(BUILD_DIR, `${def.artifactBase}.r1cs`);
    const circomSrc = join(REPO_ROOT, 'packages/circuit-lib/circuits', def.file);
    if (!existsSync(r1cs)) throw new Error(`missing compiled r1cs: ${r1cs}`);
    const dir = resolve(outDir);
    mkdirSync(dir, { recursive: true });
    const outZkey = join(dir, `${def.artifactBase}_0000.zkey`);
    snarkjs(['groth16', 'setup', r1cs, resolve(ptauPath), outZkey]);
    const manifest = {
      schemaVersion: 1,
      circuitId: def.id,
      circuitVersion: def.version,
      gitCommit: gitCommit(),
      circom: circomMeta(),
      circuitSourceSha256: existsSync(circomSrc) ? sha256File(circomSrc) : 'unknown',
      r1csSha256: sha256File(r1cs),
      ptau: { ...PROD_PTAU, actualSha256: ptauSha256 },
      initialZkeySha256: sha256File(outZkey),
      minContributors: 3,
      contributions: [],
      beacon: null,
      exports: null,
    };
    writeFileSync(manifestFile(dir, def.id), `${JSON.stringify(manifest, null, 2)}\n`);
    log(`ceremony init wrote ${outZkey} (UNSAFE Phase-0 — requires >= 3 contributions + drand beacon)`);
    break;
  }

  case 'contribute': {
    const [circuitId, ptauPath, inZkey, outZkey, name, attestationPath] = rest;
    if (!circuitId || !ptauPath || !inZkey || !outZkey || !name) {
      throw new Error(
        'usage: ceremony.mjs contribute <circuitId> <ptauFile> <inZkey> <outZkey> <contributorName> [attestationJson]',
      );
    }
    const def = getCircuitDefinition(circuitId);
    verifyPinnedPtau(ptauPath);
    const r1cs = join(BUILD_DIR, `${def.artifactBase}.r1cs`);
    const outDir = dirname(resolve(outZkey));
    const { path: mPath, data: manifest } = loadManifest(outDir, def.id);
    if (manifest.contributions.some((c) => c.contributor === name)) {
      throw new Error(`duplicate contributor "${name}" rejected`);
    }

    // 1. Mandatory pre-contribution verification of incoming zkey chain
    snarkjs(['zkey', 'verify', r1cs, resolve(ptauPath), resolve(inZkey)]);
    const inZkeySha256 = sha256File(resolve(inZkey));

    // 2. Pipe 48 bytes of CSPRNG hex entropy over stdin (not process argv)
    const entropy = randomBytes(48).toString('hex');
    const res = spawnSync(
      process.execPath,
      [snarkjsCli(), 'zkey', 'contribute', resolve(inZkey), resolve(outZkey), `--name=${name}`, '-v'],
      { input: `${entropy}\n`, encoding: 'utf8' },
    );
    if (res.status !== 0) {
      throw new Error(`snarkjs zkey contribute failed: ${res.stderr || res.stdout}`);
    }
    process.stdout.write(res.stdout);

    // 3. Mandatory post-contribution verification of resulting zkey chain
    snarkjs(['zkey', 'verify', r1cs, resolve(ptauPath), resolve(outZkey)]);
    const outZkeySha256 = sha256File(resolve(outZkey));

    const entry = {
      index: manifest.contributions.length + 1,
      contributor: name,
      inZkeySha256,
      outZkeySha256,
      timestamp: new Date().toISOString(),
    };
    if (attestationPath) {
      entry.attestation = JSON.parse(readFileSync(resolve(attestationPath), 'utf8'));
      verifyAttestation(entry, def.id);
    }
    manifest.contributions.push(entry);
    writeFileSync(mPath, `${JSON.stringify(manifest, null, 2)}\n`);
    log(`contribution "${name}" verified and recorded in ${mPath}`);
    break;
  }

  case 'attest': {
    const [circuitId, inZkey, outZkey, name, privKeyPemPath, outAttestationPath] = rest;
    if (!circuitId || !inZkey || !outZkey || !name || !privKeyPemPath || !outAttestationPath) {
      throw new Error(
        'usage: ceremony.mjs attest <circuitId> <inZkey> <outZkey> <contributorName> <privKeyPem> <outAttestationJson>',
      );
    }
    const def = getCircuitDefinition(circuitId);
    const privKey = createPrivateKey(readFileSync(resolve(privKeyPemPath), 'utf8'));
    const pubKey = createPublicKey(privKey);
    const pubKeyPem = pubKey.export({ type: 'spki', format: 'pem' }).toString();
    const pubKeySha256 = createHash('sha256')
      .update(pubKey.export({ type: 'spki', format: 'der' }))
      .digest('hex');
    const att = {
      circuitId: def.id,
      contributor: name,
      pubKeyPem,
      pubKeySha256,
      inZkeySha256: sha256File(resolve(inZkey)),
      outZkeySha256: sha256File(resolve(outZkey)),
      timestamp: new Date().toISOString(),
    };
    const sigHex = cryptoSign(null, canonicalAttestationBytes(att), privKey).toString('hex');
    const payload = { ...att, signatureHex: sigHex };
    writeFileSync(resolve(outAttestationPath), `${JSON.stringify(payload, null, 2)}\n`);
    // Attach to manifest if present in outZkey directory
    const mPath = manifestFile(dirname(resolve(outZkey)), def.id);
    if (existsSync(mPath)) {
      const m = JSON.parse(readFileSync(mPath, 'utf8'));
      const target = m.contributions.find(
        (c) => c.contributor === name && c.outZkeySha256 === att.outZkeySha256,
      );
      if (target) {
        verifyAttestation({ ...target, attestation: payload }, def.id);
        target.attestation = payload;
        writeFileSync(mPath, `${JSON.stringify(m, null, 2)}\n`);
      }
    }
    log(`signed Ed25519 attestation written to ${outAttestationPath}`);
    break;
  }

  case 'beacon': {
    const [circuitId, ptauPath, inZkey, outZkey, drandJsonFile, expectedRoundRaw, iterations = '10'] = rest;
    if (!circuitId || !ptauPath || !inZkey || !outZkey || !drandJsonFile || !expectedRoundRaw) {
      throw new Error(
        'usage: ceremony.mjs beacon <circuitId> <ptauFile> <inZkey> <outZkey> <drandJsonFile> <expectedRound> [iterations]',
      );
    }
    const def = getCircuitDefinition(circuitId);
    verifyPinnedPtau(ptauPath);
    const r1cs = join(BUILD_DIR, `${def.artifactBase}.r1cs`);
    const outDir = dirname(resolve(outZkey));
    const { path: mPath, data: manifest } = loadManifest(outDir, def.id);
    assertMinContributions(manifest, 3);

    const payload = JSON.parse(readFileSync(resolve(drandJsonFile), 'utf8'));
    const verifiedBeacon = validateDrandBeaconPayload(
      payload,
      Number(expectedRoundRaw),
      DRAND_QUICKNET.chainHash,
    );

    snarkjs(['zkey', 'verify', r1cs, resolve(ptauPath), resolve(inZkey)]);
    const out = snarkjs([
      'zkey',
      'beacon',
      resolve(inZkey),
      resolve(outZkey),
      verifiedBeacon.randomness,
      iterations,
      `-n=drand-quicknet-${verifiedBeacon.round}`,
    ]);
    process.stdout.write(out);
    snarkjs(['zkey', 'verify', r1cs, resolve(ptauPath), resolve(outZkey)]);

    manifest.beacon = {
      chainName: DRAND_QUICKNET.name,
      chainHash: DRAND_QUICKNET.chainHash,
      round: verifiedBeacon.round,
      randomness: verifiedBeacon.randomness,
      signatureSha256: createHash('sha256').update(Buffer.from(verifiedBeacon.signature, 'hex')).digest('hex'),
      iterations: Number(iterations),
      finalZkeySha256: sha256File(resolve(outZkey)),
    };
    writeFileSync(mPath, `${JSON.stringify(manifest, null, 2)}\n`);
    log(`final beacon zkey written and verified at ${outZkey}`);
    break;
  }

  case 'verify': {
    const [circuitId, ptauPath, zkeyPath] = rest;
    if (!circuitId || !ptauPath || !zkeyPath) {
      throw new Error('usage: ceremony.mjs verify <circuitId> <ptauFile> <zkey>');
    }
    const def = getCircuitDefinition(circuitId);
    verifyPinnedPtau(ptauPath);
    const r1cs = join(BUILD_DIR, `${def.artifactBase}.r1cs`);
    const out = snarkjs(['zkey', 'verify', r1cs, resolve(ptauPath), resolve(zkeyPath)]);
    process.stdout.write(out);
    log(`ceremony transcript verified for ${circuitId}`);
    break;
  }

  case 'export': {
    const [circuitId, ptauPath, zkeyPath, outVkey, outSol] = rest;
    if (!circuitId || !ptauPath || !zkeyPath || !outVkey) {
      throw new Error('usage: ceremony.mjs export <circuitId> <ptauFile> <zkey> <outVkey> [outSol]');
    }
    const def = getCircuitDefinition(circuitId);
    verifyPinnedPtau(ptauPath);
    const r1cs = join(BUILD_DIR, `${def.artifactBase}.r1cs`);
    const zkeyDir = dirname(resolve(zkeyPath));
    const { path: mPath, data: manifest } = loadManifest(zkeyDir, def.id);
    // Mandatory final zkey verification + transcript-to-manifest + Ed25519 attestation enforcement
    const verifyOut = snarkjs(['zkey', 'verify', r1cs, resolve(ptauPath), resolve(zkeyPath)]);
    assertMinContributions(manifest, 3, true, verifyOut);
    if (!manifest.beacon || manifest.beacon.chainHash !== DRAND_QUICKNET.chainHash) {
      throw new Error('ceremony manifest missing verified drand quicknet beacon');
    }

    snarkjs(['zkey', 'export', 'verificationkey', resolve(zkeyPath), resolve(outVkey)]);
    const vk = JSON.parse(readFileSync(resolve(outVkey), 'utf8'));
    assertSecureVerificationKey(vk, `${circuitId} ceremony verification key`);
    log(`verified zkey + gamma_2 != delta_2 and exported ${outVkey}`);

    let solSha256 = null;
    if (outSol) {
      snarkjs(['zkey', 'export', 'solidityverifier', resolve(zkeyPath), resolve(outSol)]);
      const contractName =
        circuitId === 'poseidon-preimage'
          ? 'VerifierPoseidonPreimage'
          : circuitId === 'merkle-inclusion'
            ? 'VerifierMerkleInclusion'
            : 'VerifierClaimAuth';
      const sol = readFileSync(resolve(outSol), 'utf8').replace(/contract Groth16Verifier/g, `contract ${contractName}`);
      writeFileSync(resolve(outSol), sol);
      solSha256 = sha256File(resolve(outSol));
      log(`exported Solidity verifier ${contractName} to ${outSol}`);
    }

    manifest.exports = {
      zkeySha256: sha256File(resolve(zkeyPath)),
      vkeySha256: sha256File(resolve(outVkey)),
      soliditySha256: solSha256,
      exportedAt: new Date().toISOString(),
    };
    writeFileSync(mPath, `${JSON.stringify(manifest, null, 2)}\n`);
    break;
  }

    default:
      throw new Error('usage: ceremony.mjs <init|contribute|attest|beacon|verify|export> ...');
}
