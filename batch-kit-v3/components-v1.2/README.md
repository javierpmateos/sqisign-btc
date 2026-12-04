# Batch verification kit (SQIsign-BTC v1.2, Sec. 6.10)

8-lane AVX-512 IFMA port of the Round-3 (nist-v3, p324_3) two-dimensional isogeny chain, checked bit-for-bit
against the reference code on real signatures.

- `fp8/`: field arithmetic (radix 2^52, 7 limbs, R = 2^364), F_p^2 and theta doubling.
- `chain/`: generic chain steps (`chain8.h`), gluing ladders (`glue8.h`), converters/checkers, benchmarks, strategy DP.
- `branches/`: verification driver over `raw/dataset.txt` (200 real signatures, distinct keys), branch audit, bi-scalar simulator.
- `capture-hooks.patch`: FIELD-TEST hooks in theta_structure.c, theta_isogenies.c, gluing.c (env vars THETA_DUMP,
  THETA_CHAIN_DUMP, THETA_CHAIN_T, GLUE_DUMP, GLUE_T). Unused hooks change no output.
- `raw/`: outputs behind every number in Sec. 6.10; `raw/batch_numbers.txt` summarizes them.

Run: `sh run_all.sh <the-sqisign checkout at nist-v3>`. Needs AVX-512 IFMA (Ice Lake / Zen 4 or later).
Cycle counts are TSC; the paper's figures come from a 2-vCPU Xeon VM at 2.7 GHz.
