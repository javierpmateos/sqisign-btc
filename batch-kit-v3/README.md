# Vectorized verification kit v3.1 (SQIsign-BTC v1.4.1, Sec. 6.10)

"Vectorized" means eight independent verifications in the lanes of 512-bit vectors, each with its own verdict. It is not algebraic batch verification (as in BIP-340): nothing is combined across signatures.

An end-to-end verifier that checks **eight SQIsign Round-3 signatures (p324_3, NIST-I) at once** with AVX-512 IFMA.
It takes encoded public keys, signatures and messages, and returns accept or reject for each one.

- **Accuracy:** it agrees with the reference `protocols_verify` on 1,000 of 1,000 inputs: 200 valid signatures plus 4 corrupted versions of each, shuffled into mixed batches.
- **Differential fuzzing:** 1,000,000 adversarially mutated inputs (13 mutation classes, ~25 % unmodified, mixed batches of eight), 0 disagreements with the reference. Raw outputs in `raw/fuzz/`.
- **Speed:** it is about **5.1× faster per signature** than the reference build on the same core: median of 15 alternating rounds, three independent runs, 5.07–5.13×.

## Run

```
sh run_all.sh <path to a checkout of the-sqisign at tag nist-v3>
```

Requirements: an x86-64 CPU with AVX-512 IFMA (Ice Lake or Sapphire Rapids and later, Zen 4 and later), gcc, cmake
and python3. The script applies `batch-split.patch`, builds the reference library and runs three programs (four with FUZZ):

1. **`bounds_check`**: every 8-lane value carries a worst-case bound (value < b·p) and a limb-growth counter, and these are propagated along the same code paths as the real computation.
   - Checked preconditions: multiplication inputs, the subtrahend of each subtraction against its offset, zero tests, and limb overflow.
   - Expected output: 0 violations in about 3 million checks.
   - The bounds do not depend on the data, so one run covers the whole program.
2. **`test_batch`**: correctness and timing.
   - Intermediate values are compared one by one with the reference code: 8,600 values from normalisations, the gluing, the splitting and the hashes; 8,000 coordinates of the gluing evaluation; and 400 bi-scalar multiplications.
   - Accept/reject decisions are compared on the valid set and on the mixed set.
   - Throughput is timed over 15 alternating rounds.
3. **`prof_batch`**: a per-stage profile of the vectorized verifier.
4. **`fuzz`** (built always, run only with `FUZZ=<n>`): differential fuzzer. Each lane's verdict is compared with `protocols_verify` on the same input; any disagreement is printed in hex so it can be replayed. Paper run: `FUZZ=125000 sh run_all.sh <checkout>` (seeds 11–18, ~1 h in total). Classes: message bit, signature bit, matrix bit, matrix top bits 196–197, hint bytes, E_aux bytes, challenge bytes, public-key bit, other key, random signature, all-zero/all-0xff, two signature bits + message bit, swapped matrix entries.

`raw/` holds the outputs behind the paper's numbers: `run_all_pristine.txt` (a fresh checkout), `e2e_15rounds.txt`,
`profile.txt`, `bounds_check.txt`, `fuzz/seed11..18.txt` (produced before class 13 was relabelled: it prints "matrix entry swapped/negated", but the code only swaps two entries), and `dataset.txt` (200 real signatures, each under a different key).

## What is vectorized and what is not

| Part | In 8 lanes | Notes |
|---|---|---|
| Canonical bases from hints (3 per signature) | yes | square root in F_p², same root as the reference |
| Challenge ladder P + [c]Q | yes | 128 bits instead of 384 (see below) |
| 1D chain of 4-isogenies (130 steps) | yes | first-step checks kept as lane masks |
| Normalisation of E_chall, splitting of E_com | yes | Fermat inversion; choice of the largest coefficient is scalar |
| Bi-scalar multiplications (Alg. 9) | yes | control flow traced per lane on plain integers, then replayed with masks |
| Final `ec_mul` when s1 ≠ 1 (73 of 400) | yes | cases gathered 8 at a time |
| Gluing: kernel normalisation, ladders, `gluing_compute`, evaluation | yes | index `pos` computed per lane, turned into masks |
| 195 generic steps of the 2D chain | yes | optimal strategy (`HALVING=1` restores the reference halving) |
| Decoding, cheap checks, hash, choice of max coefficient | no | about 1.3 % of the vectorized time |

The arithmetic uses radix 2^52 with 7 limbs and Montgomery constant R = 2^364. The Montgomery fold of p = 3·2^324 − 1 uses two `vpmadd52` instructions with the constant 3·2^12, and no mask is needed. F_p² products and squarings are compiled as real functions, because inlining everything makes the code front-end bound.

## Two improvements for the reference code (no SIMD needed)

1. **`ec_ladder3pt` in verification:**
   - It runs over `NWORDS_ORDER` × 64 = 384 bits, but the challenge has 128 bits. It is decoded from 16 bytes, so the upper words are zero.
   - In the 3-point ladder, zero bits above the top bit leave X1 unchanged, so running over 128 bits gives the same point. This was checked byte for byte on 200 signatures.
   - Cost: 0.583 → 0.194 Mcycles, about 4.5 % of a verification.
2. **`hash_to_challenge` → `public_key_to_bytes` → `proj_to_bytes`:**
   - It inverts C to encode A/C, but C = 1 for every decoded public key.
   - That inversion costs about 16,000 of the hash's 18,300 cycles. With C = 1 the bytes are those of A itself, checked on 200 hashes.

## Previous components

`components-v1.2/` holds the v1.2 kit: per-component tests on captured states, including the 2D generic steps and the gluing ladders, and the capture hooks.

## Proposed changes to the reference verifier (`reference-diffs/`)

Against `nist-v3` (6d01770); apply with `git apply`. With both applied, the 42 functional and KAT tests of the
reference build pass (`ctest -E "ct|bench"`, broadwell, Release; three security levels).

- `change1-ladder.diff`: `ec_ladder3pt` takes the number of bits to process; verification passes `CHALLENGE_BITS`.
  It is called only from verification.
- `change2-hash.diff`: `hash_to_challenge_verify`, used only by `protocols_verify`, encodes A directly when C = 1
  (asserted, as `protocols_verify` already does). `hash_to_challenge`, used by signing, is unchanged.
