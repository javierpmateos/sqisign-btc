# SQIsign in Bitcoin: a field evaluation on Round 3 (working paper v1.4.2)

Paper, code and raw data. Every measurement runs against the official SQIsign Round-3 reference code
(`the-sqisign`, tag `nist-v3`, commit `6d017708`, parameter set `p324_3`).

| folder | contents |
|---|---|
| `paper/` | the paper (PDF and LaTeX source) |
| `harness/` | field tests: opcode, weights, budget validator, malleability, rejection cost, economics. `harness/README.md` |
| `hdkit/` | public key derivation (CKDpub/CKDpriv) on Round 3. `hdkit/README-hd.md` |
| `batch-kit-v3/` | the 8-lane AVX-512 IFMA vectorized verifier, differential fuzzer and raw outputs. `batch-kit-v3/README.md` |
| `reference-diffs/` | two minimal changes to the reference verifier (ladder bit count; no inversion of C = 1 when hashing in verification) |
| `CHANGES-v142.md` | changes since v1.4.1 |

Reproduce: run the commands in the paper's appendix "Reproducibility" from this folder, after cloning the reference
into `./the-sqisign`. The vectorized verifier needs a CPU with AVX-512 IFMA. `harness/check_numbers.py` checks every
quantitative claim in the paper against the raw outputs (219 checks).

Status: working paper, not peer reviewed. Its main conclusion is that OP_SQISIGN cannot be activated with
Round-3 SQIsign as specified, because the scheme is not strongly unforgeable (Section 7).

## Contributions to the reference implementation

The two verifier changes in `reference-diffs/` were reported to the SQIsign team on December 4, 2026,
submitted upstream and tracked by the team in [issue #34](https://github.com/SQISign/the-sqisign/issues/34):

- [#32](https://github.com/SQISign/the-sqisign/pull/32), 3-point ladder over `CHALLENGE_BITS` only
  (about 4.5% of a level-1 verification): **merged** on December 16, 2026
  (commit [4392da5](https://github.com/SQISign/the-sqisign/commit/4392da594bbd099b6ecd7b2fa8431c2ba498c4cc)).
- [#33](https://github.com/SQISign/the-sqisign/pull/33), no inversion of C = 1 when hashing in verification
  (about 0.2%): open, under review.
- [#41](https://github.com/SQISign/the-sqisign/pull/41), fuzzing harness `apps/fuzz_verify.c`: signal oracle
  failures with `abort()`; the null store it used is removed by clang, so the oracle never fired in clang and
  afl-clang-lto builds: open, under review.
- [Issue #42](https://github.com/SQISign/the-sqisign/issues/42): the harness oracle conflicts with the alternative
  signature encodings documented in Section 7; two options proposed to the team.
