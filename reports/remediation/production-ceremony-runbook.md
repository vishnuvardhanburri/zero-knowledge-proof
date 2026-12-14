# Production Groth16 Trusted Setup Ceremony Runbook

**Status:** NOT YET EXECUTED (Development/test keys in `packages/circuit-lib/build/` are single-machine dev keys only).  
**Applicable Circuits (tracked as three separate ceremonies):**
1. `poseidon-preimage@1.0.0`
2. `merkle-inclusion@2.0.0` (bumped from `1.0.0` due to added `isZero === 1` constraint)
3. `claim-auth@1.0.0`

## 1. Security Model & Policy Choices
- **Phase-0 keys are NEVER acceptable:** Any `.zkey` without Phase-2 contributions + public beacon leaves `vk_gamma_2 == vk_delta_2` (`ZKP-001`), allowing arbitrary proof forgery without a witness.
- **Necessary vs. Sufficient:** `vk_gamma_2 != vk_delta_2` (`assertSecureVerificationKey`) is a mandatory sanity check, **not** proof of an honest setup.
- **Why N >= 3 Independent Operators (Policy Choice):** `snarkjs` mathematically requires at least one Phase-2 contribution for soundness (assuming that contributor's toxic waste is never leaked). We enforce **N >= 3 unique contributors on isolated single-user hosts** via `<circuitId>.ceremony.json` as an operational defense-in-depth policy so compromise requires collusion of all 3 operators.
- **Mandatory Pre- & Post-Contribution Verification:** `snarkjs zkey contribute` does not verify prior contributions in an incoming `.zkey`. `ceremony.mjs contribute` runs `snarkjs zkey verify` on **both** incoming and outgoing `.zkey` files.
- **Entropy Handling:** `ceremony.mjs contribute` pipes 48 bytes of CSPRNG hex entropy over `stdin` (avoiding `-e=...` process-argument exposure in `ps`), never logs entropy, and never writes it to transcripts. Because JavaScript strings remain in process memory until GC, operators **must** run on isolated single-user hosts.

## 2. Pinned Production Phase-1 PTau (Power-12 vs. Dev Power-16 Reconciliation)
- **File:** `ppot_0080_12.ptau` (Privacy & Scaling Explorations Perpetual Powers of Tau, 80th contribution, power `12` = $2^{12} = 4,096$ constraints)
- **URL:** `https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_12.ptau`
- **Pinned SHA-256:** `35e163120e724a60853d0dd76ec54037f7c7b00584392255f71a4341d5a05c50`
- **Constraint Margin Reconciliation:** The three frozen circuits have `240` (`poseidon-preimage`), `974` (`merkle-inclusion`), and `240` (`claim-auth`) constraints. Power `12` ($4,096$ constraints) provides **4.2× headroom** over the largest circuit (`974` constraints). Local dev/CI uses `ptau16_dev.ptau` (power `16` = $65,536$ constraints, matching `CIRCUIT_DEFS.constraints.max` for future circuit growth) solely for automated testing. Any future circuit exceeding `4,096` constraints must upgrade the pinned production PTau to `ppot_0080_14.ptau` or `ppot_0080_16.ptau` with a new pinned SHA-256.
- `ceremony.mjs` rejects any `.ptau` whose SHA-256 does not match this exact digest.

## 3. Public Randomness Beacon Specification (`drand` `quicknet`)
- **Chain:** League of Entropy `drand` `quicknet`
  - `chainHash`: `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`
  - `genesisTime`: `1692803367`
  - `period`: `3` seconds
- **Official Round Mapping (`drandRoundAt`):**
  $$R(t) = \left\lfloor \frac{t - \text{genesisTime}}{\text{period}} \right\rfloor + 1$$
- **Target Round Rule:** Before the final contribution completes, the coordinator publicly commits to `T_target = T_commit + 300` seconds and selects `R = drandRoundAt(T_target)` (the round **active at `T_target`**, which is strictly in the future relative to `T_commit`).
- **Fetch & Verification:** After `T_target` passes, fetch `https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/<R>` to `drand-<R>.json`, verify the BLS12-381 signature with `drand-client` against the `quicknet` public key, and pass `drand-<R>.json` + `<R>` to `ceremony.mjs beacon` (which verifies `chainHash`, `round`, and `sha256(signature) == randomness`).

## 4. Step-by-Step Procedure (Repeat Per Circuit)
```bash
# 1. Verify Phase-1 PTau and initialize
npm run build -w @zkpe/circuit-lib
node packages/circuit-lib/scripts/ceremony.mjs init poseidon-preimage ./ppot_0080_12.ptau ./ceremony-out

# 2. Contributors 1..3 (on isolated hosts; verifies incoming & outgoing zkey + signed Ed25519 attestation)
node packages/circuit-lib/scripts/ceremony.mjs contribute \
  poseidon-preimage ./ppot_0080_12.ptau \
  ./ceremony-out/poseidon-preimage_0000.zkey \
  ./ceremony-out/poseidon-preimage_0001.zkey \
  "contributor-1-<org>"
node packages/circuit-lib/scripts/ceremony.mjs attest \
  poseidon-preimage \
  ./ceremony-out/poseidon-preimage_0000.zkey \
  ./ceremony-out/poseidon-preimage_0001.zkey \
  "contributor-1-<org>" \
  ./operator1-ed25519-priv.pem \
  ./ceremony-out/poseidon-preimage_0001.attestation.json

# 3. Apply pre-committed drand quicknet beacon (requires >= 3 unique contributors)
node packages/circuit-lib/scripts/ceremony.mjs beacon \
  poseidon-preimage ./ppot_0080_12.ptau \
  ./ceremony-out/poseidon-preimage_0003.zkey \
  ./ceremony-out/poseidon-preimage.zkey \
  ./drand-<R>.json <R> 10

# 4. Export (automatically verifies final zkey against R1CS + PTau + manifest + gamma != delta)
node packages/circuit-lib/scripts/ceremony.mjs export \
  poseidon-preimage ./ppot_0080_12.ptau \
  ./ceremony-out/poseidon-preimage.zkey \
  ./ceremony-out/poseidon-preimage.vkey.json \
  ./ceremony-out/VerifierPoseidonPreimage.sol
```
Repeat independently for `merkle-inclusion` and `claim-auth`, then run `npm run certify -w @zkpe/circuit-lib`.

## 5. Required Evidence Archive (Per Circuit)
Archive `<circuitId>.ceremony.json` plus:
1. Git commit SHA and `.circom` source SHA-256 hash.
2. Circom compiler version (`circom --version`) and binary SHA-256 hash.
3. `.r1cs` SHA-256 hash and `ppot_0080_12.ptau` SHA-256 hash.
4. Every intermediate input and output `.zkey` SHA-256 hash.
5. Full contribution transcripts and signed contributor attestations.
6. Pre-committed `drand` `quicknet` round, `drand-<R>.json`, and BLS verification log.
7. Final `.zkey`, `.vkey.json`, and `Verifier*.sol` SHA-256 hashes.
8. Complete `snarkjs zkey verify` stdout showing exit code `0`.
