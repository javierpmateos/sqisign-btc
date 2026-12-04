# SQIsign in Bitcoin — field tests on SQIsign Round 3 (2026-11-03; revised 2026-11-06, 2026-11-27, 2026-11-28, 2026-12-04)

Kit for the paper "SQIsign in Bitcoin: A Field Evaluation on Round 3, with Public Key Derivation" (v1.4.2,
`../paper/sqisign-btc-v142.tex`; first written for v1.1). Corrections since v0.9 are in `../CHANGELOG.md`.

**v1.1 (2026-11-28):** OP_SQISIGN is now OP_SUCCESS208 (`0xd0`; 0xbb is BIP-443 OP_CHECKCONTRACTVERIFY).
Single-leaf (depth-0) P2MR outputs are anyone-can-spend under BIP-360 v0.12.1, so every figure now uses the
minimal valid construction, P2MR depth 1 (SQIsign leaf + backup leaf), 701 WU. Figures below marked "v1.0" are
kept for the record only.

**v1.4.2 (2026-12-04):**
- Edge rule (ii) of Def. 4.1 changed: a leaf whose BIP-342 pre-scan meets a still-unassigned OP_SUCCESSx costs 0
  (v1.4.1 counted one unit with nothing verified). `block_budget_sim.py` implements it, has a new 2-byte leaf
  `OP_SUCCESS209 OP_SQISIGN`, and `block_budget.txt` is the run of 2026-12-04. The v1.4.1 run is kept in
  `rerun-2026-12-04/block_budget_v141.txt`. `success_rule.py` is a dependency-free check of the same rule and of the weights.
- `econ.py` section (f) now has two ECLIPSE profiles: as published, and the consensus profile with deterministic
  Miller-Rabin bases (x1.44 verification, from the ECLIPSE paper's own figure). `eclipse_cited.txt` was rewritten
  from the full preprint.
- `check_numbers.py` was updated for v1.4.2: 219 checks, all match (`check.txt`).
- `build.sh` takes `S=` from the environment.
- Full rerun on 2026-12-04 from a fresh `nist-v3` clone (`rerun-2026-12-04/`). Identical: dmdc, reuse, negs,
  variants32, btc_witness, econ (a-e), vprof_whatif. Fee market: identical up to the 5th decimal of the MILP gap.
  `fuzz` and `canon` draw fresh random keys, so their counts vary (27 -> 23 and 44 -> 45 accepted flips, same
  bytes and bits). Timings come from another, slower VM (Xeon 2.1 GHz, 2 vCPUs) and are not comparable; the
  paper's timings are those of the original VM.

Everything here runs against the **official** SQIsign Round-3 code: `the-sqisign` tag `nist-v3`,
commit `6d017708db403bf83977fa70770fc4f7f9e9ff21`, parameter set `p324_3` (NIST-I).

## Reproduce

```sh
git clone --depth 1 --branch nist-v3 https://github.com/SQISign/the-sqisign.git
cd the-sqisign && git apply ../harness/fieldtest-hooks.patch          # 31 lines: prng.c seed hook + sign.c probes
git apply ../harness/verify-profile.patch                              # rdtsc at the 6 stages of protocols_verify() (optional; needed for vprof)
mkdir build-rel && cd build-rel
cmake -DSQISIGN_BUILD_TYPE=broadwell -DCMAKE_BUILD_TYPE=Release .. && make -j
ctest -R p324_3 -E ct                                          # 13/13 pass incl. official KATs, with one or both patches
cd ../../harness && S=../the-sqisign sh build.sh               # S = your the-sqisign checkout
./fieldtest bench 300 ; ./fieldtest dmdc 200 ; ./fieldtest reuse
./fieldtest fuzz 60 ; ./fieldtest malleate 100 ; ./fieldtest canon 12 12 ; ./fieldtest vloop 1000
python3 btc_witness.py ; python3 canon.py 30
./fieldtest negs 300                                           # S -> -S on Canon-fixed sigs   -> negs.txt
taskset -c 2 ./fieldtest reject 300                            # rejection cost (run ALONE)     -> reject.txt
taskset -c 2 ./fieldtest vprof 300                             # stage profile + rejection stage -> vprof.txt
taskset -c 2 python3 schnorr_reject.py 5000                    # BIP-340, same core (coincurve) -> schnorr_reject.txt
taskset -c 2 ./fieldtest rejw 300                              # worst-case rejection (run ALONE) -> rejw_wsl.txt, rejw_wsl_r2.txt
taskset -c 2 python3 schnorr_reject.py 5000                    # right after rejw, same session      -> schnorr_reject_r2.txt
python3 variants32.py 30 > variants32.txt                      # >= 31 key-free alternative encodings per signature
python3 block_budget_sim.py > block_budget.txt                 # static vs execution-time budget, script cache
python3 vprof_whatif.py > vprof_whatif.txt                     # hypothetical speed-ups (Amdahl, NOT measured)
python3 econ.py > econ.txt                                     # quota economics + ratios       -> econ.txt
                                                               # section (f): ECLIPSE from eclipse_cited.txt (CITED)
python3 -m venv .venv && .venv/bin/pip install -r requirements-fee.txt
.venv/bin/python fee_market_sim.py > fee_market.txt           # SYNTHETIC two-resource fee market
python3 check_numbers.py ../paper/sqisign-btc-v142.tex > check.txt    # every number in the paper vs raw outputs (uses gen_tables.py)
```

`build.sh` now defaults to `S=$HOME/sqisign-btc/the-sqisign`. It needs the OpenSSL
headers (`libssl-dev`); without root, extract the matching `.deb` and pass
`EXTRA_CFLAGS="-I<dir>/usr/include -I<dir>/usr/include/x86_64-linux-gnu" CRYPTO_LIB="-l:libcrypto.so.3"`.

`fieldtest-hooks.patch` does not touch verification; `verify-profile.patch` only adds timestamps to it. With the hook unused, KAT outputs are byte-identical to upstream with either or both patches applied.

## Files

| file | what |
|---|---|
| `fieldtest-hooks.patch` | `sqisign_fieldtest_set_next_seed()` (inject the 48-byte signing root seed) + rdtsc probes around `commit()` + export of `E_com.A` |
| `fieldtest.c`, `build.sh` | harness: bench / dmdc / reuse / fuzz / malleate / signmsg / verify |
| `btc_witness.py` | real BIP-141 weights with real pk/sig bytes; minimal tapscript evaluator calling the real verifier |
| `fieldtest negs` | reproduces ONE reported equivalence (S -> -S on Canon-fixed sigs); deliberately not a search |
| `verify-profile.patch` | written 2026-11-06 (the patch named in the work plan was not in the kit): rdtsc at the 6 stage boundaries of `protocols_verify()` + stage of the failing return; no check or return value changed |
| `fieldtest vprof` | per-stage cycles of a valid verify (TSC calibrated against CLOCK_MONOTONIC) + measured rejection stage of every `reject` case |
| `fieldtest reject` | times `sqisign_verify()` on inputs invalid in 11 different places vs. a valid one, random order |
| `schnorr_reject.py` | BIP-340 valid/invalid verify cost, same machine and core (libsecp256k1 via coincurve 21.0.0) |
| `fieldtest rejw` | valid signature vs the same signature under a 1-bit-different message, another key, an altered challenge byte; interleaved in one process; records the rejection stage (needs verify-profile.patch) |
| `fieldtest vserve` | line-oriented verifier on stdin (`pkhex sighex msghex` -> 1/0), used by `block_budget_sim.py` |
| `block_budget_sim.py` | minimal block validator with a wtxid-keyed script cache and random-order (parallel-like) checks; compares the execution-time budget charge (first v1.0 draft), the static count without and with the "must verify" rule (Def. 4.1/4.2); real verifier calls -> `block_budget.txt` |
| `vprof_whatif.py` | Amdahl arithmetic on `vprof.txt` (2D chain 2x/3x, bases+matrix removed, speed-up to halve) -> `vprof_whatif.txt` |
| `fee_market_sim.py`, `requirements-fee.txt` | SYNTHETIC mempool (Schnorr / SHRINCS / SQIsign), greedy vs revenue-optimal builder under weight + budget, LP shadow price of the budget; PuLP 2.9.0 + HiGHS/CBC -> `fee_market.txt` |
| `econ.py` | fair-weight / quota-exhaustion arithmetic and the additive worst case; reads bench.txt, `../hdkit/baseline.txt` (BIP-340 range: native 29.4 µs, bundled 25.5 µs), btc_results.json, reject.txt. `schnorr.txt` (25.2 µs, Nov 4) is kept for the record but no longer used |
| `eclipse_cited.txt` | ECLIPSE (ePrint 2026/2312) figures CITED from the current abstract, not measured (code not public); read by `econ.py` (f) |
| `spec_8_4_2.txt` | Sec. 8.4.2 of the Round-3 specification (pdftotext), checked verbatim against the paper by `check_numbers.py` |
| `variants32.py` | 16 variants of Canon(sig) and of its S -> -S image: 32 distinct valid strings per signature (960/960 on 30) -> `variants32.txt` |
| `gen_tables.py` | builds the block-validator and rejw table rows of the paper from the raw outputs (also used by check_numbers.py) |
| `check_numbers.py` | asserts every number added to the paper in the Nov-2026 revision matches the raw outputs; also covers the Schnorr range, the additive budget and the key-derivation runs in `../hdkit` |
| `*.txt`, `btc_results.json` | raw outputs of the runs reported below |

## Results (Intel Xeon, AVX-512, 2.7 GHz TSC, single core pinned)

| metric | measured | paper v0.9 |
|---|---|---|
| pk / sig | 83 B / 200 B | 64 B / 148 B |
| sign (median, n=300) | 25.1 ms (67.7 Mcyc TSC) | 29.8 ms |
| verify (median, n=300) | 3.17 ms (8.6 Mcyc TSC) | 1.5 ms |
| commitment share of signing | 28.6 % (~7 ms) | 43.6 % |
| weight, `<pk> OP_SQISIGN`, P2MR depth 1 (+ backup leaf) | 701 wu / 176 vB / 5,706 tx/block | 630 / 158 / 6,349 |
| weight, same, P2TR single leaf (pre-quantum key path) | 701 wu / 176 vB / 5,706 tx/block | — |
| weight, same, P2MR depth 0 | 669 wu — anyone-can-spend (BIP-360 v0.12.1), NOT a valid construction | — |
| 500-tx quota block validation, 1 core | 1.59 s | 0.75 s |

DMDC (seed = HKDF(HMAC-SHA256(sk_seed, dom‖pk‖m)), 48 B) on real SQIsign: 200/200 on determinism, identical
E_com across two stateless signers, verification under the unmodified verifier, message/key separation, hedged
variant. Overhead: none measurable (26.06 vs 26.04 ms).

Seed reuse across two messages: same E_com, both verify, different challenges (special-soundness precondition).

Paper's leaf (`OP_SQISIGN` alone, pk from witness): fails BIP-342 (empty stack) for everyone; with a TRUE left on
the stack it accepts an attacker's own key (leaf commits to no key). `<pk> OP_SQISIGN` behaves correctly.

Verification fuzz: 0 accepts for truncation, extension, wrong pk, wrong message, all-zero. **But** toggling value-bit
197 of basis-change-matrix entries 1, 2, 3 (sig bytes 131, 156, 181, mask 0x20) in any combination yields a
different 200-byte signature that the official verifier accepts: 7 alternatives from bit 197 alone, 20/20 and
100/100 in two independent runs. Bit 196 of entries 0 and 2 also works ~37% of the time. Not a forgery; it is
signature malleability (no strong unforgeability of the encoding). Related but different mechanism: ePrint 2026/1305.
Exhaustive scan (12 sigs x 1,600 bits): 44 accepted flips, all on value bits 196/197 of matrix entries.
After clearing bit 197, exactly one more variant per signature: R -> [1+2^196]R (40/40). Each signature
therefore has >= 16 valid encodings (480/480 enumerated variants verified on 30 signatures).

Candidate canonical form (`canon.py`): reduce entries mod 2^197; if bit 196 of the first odd entry of column 0 is
set, add 2^196 mod 2^197 to the odd entries of column 0. 30/30 verify, idempotent, the 16 enumerated variants
collapse, 0/2,360 canonical single-bit neighbours verify. Only 3/30 honest signatures are canonical as produced.
**It is NOT complete** (`negs.txt`): negating the second matrix column of a Canon-fixed signature,
(e1, e3) -> (-e1, -e3) mod 2^197 (S -> -S), gives a different string that is itself Canon-fixed and verifies:
300/300. An earlier version of this README said "all variants collapse"; that holds only for the bit-196/197
variants. Canon is therefore not proposed for consensus; the paper now requires the canonical encoding defined by
the SQIsign specification, with a uniqueness proof. No further search for variants was done (to be coordinated
with the SQIsign team).

Rejection cost (`reject.txt`, `schnorr_reject.txt`; second machine: AMD Ryzen 7 7435HS laptop, WSL2, Linux 6.6,
GCC 13.3, same build without verify-profile.patch; 13/13 p324_3 tests pass; one pinned core, n=300, cases in
random order). Medians:
valid 7,843 us; length 0.2 us; out-of-range matrix / singular curve 2.4-2.8 us; random pk A 871 us; every
well-formed invalid input (altered chl, other key, foreign/random E_aux, random bytes passing cheap checks)
3,575-4,127 us = 0.51-0.53 of a valid verify. Rejection stage MEASURED (`vprof.txt`, 300/300 per case): length
-> API check; bad matrix -> stage 1; singular curves -> stage 2; random pk A -> stage 3 (challenge isogeny);
every well-formed invalid input -> stage 5 (2D chain), after ~1.3 ms = 30-31% of a valid chain (21% for a
foreign E_aux). BIP-340 on the same core:
74.5 us valid, 74.9-75.2 us invalid (no early exit). Junk SQIsign signature = ~55 Schnorr verifications,
~18x Schnorr per relayed byte. This machine is 2.47x (SQIsign) / 2.92x (Schnorr) slower than the VM, so only
same-machine ratios are used.

Verify profile (`vprof.txt`, verify-profile.patch, n=300, same laptop): valid verify 6,494.54 us total; 2D isogeny
chain 4,421.69 us = 68.1% (IQR 66.4-69.5%); challenge isogeny 17.2%; canonical bases + matrix 14.0%; stages 1-2
under 1 us; hash 0.2%.

Quota economics (`econ.txt`): CPU priced like BIP-342 sigops = 6,296 units per SQIsign check -> P2MR spend
6,622 WU (9.9x real; 6.5x / 6.7x a stateful SHRINCS spend with 580 B / 548 B signatures; heavier than any
stateless SHRINCS spend below 6,187 B). SHRINCS sizes: Blockstream post (May 2026) ~580 B stateful, ~4,336 B
(2^32) / ~4,496 B (2^40) stateless; draft BIP (Aug 2026) 548 B min stateful, 5,777 B stateless, 48 B pk; 48 B
pk assumed throughout. Def. 4.1 now allows ONE OP_SQISIGN verification per input (rule A; since 2026-11-27 the
budget is counted statically, Def. 4.2): filling the 500-unit quota needs 500 single-leaf P2MR inputs = 56,931 vB (one-shot), 78,390 vB (sustained), 84,000 vB (separate spends)
per block; sustained per day 11,288,160 vB = 0.113 / 0.564 / 2.258 / 11.288 BTC at 1 / 5 / 20 / 100 sat/vB.
Before rule A one input could fill it for 542 vB. Option C: to stay no heavier than stateful SHRINCS (580 B) a
check may be charged at most 689 units (10.9% of fair, 89.1% discount).

Scaling: 1 core 3.265 ms/verify; 2 concurrent cores 1.666 ms/verify effective. BIP-340 on the same machine:
25.5 us (coincurve's bundled libsecp256k1) to 29.4 us (native build) -> SQIsign 108-124x (`../hdkit/baseline.txt`;
the earlier 25.2 us / ~126x "upper bound" was wrong: the native build is the slower one).

Worst-case rejection (`rejw_wsl.txt`, second machine, n=300, interleaved, one process): a VALID signature under a
message with one bit flipped is rejected only at the final hash comparison (stage 6, 300/300) and costs 0.997 of
a valid verification; the same signature under another key 0.522, with an altered challenge byte 0.523 (stage 5).
The "about half" figure above holds only for those cases. Worst-case junk = ~104 BIP-340 verifications, 23.6 us
per relayed byte (34x Schnorr); scaled to the VM, ~3.16 ms (316 per core-second).

Static budget (`block_budget.txt`): charging the budget when OP_SQISIGN executes splits the chain once nodes cache
scripts: a 501-input block was rejected with a cold cache and accepted with a warm or half-warm one. The revised
Def. 4.2 counts one unit per input whose revealed leaf CONTAINS the opcode (parsed, not a byte search), allows one
OP_SQISIGN per leaf, and requires that input to verify a non-empty signature: 499/500 accepted and 501 rejected
in all six modes, before any verification. Without the "must verify" rule, the leaf `OP_0 OP_IF OP_SQISIGN
OP_ENDIF OP_1` consumes a unit with no signature (387 WU), making the budget 1.7-2.6x cheaper to occupy (`econ.txt` b2).

Fee market (`fee_market.txt`, SYNTHETIC): greedy-by-feerate loses <= 0.003% of optimal revenue (0.045% with
1-5-input SQIsign txs); the budget's shadow price is 0 while SQIsign demand < 500/block and 386-7,288 sat/unit
above it (2.3-43.4 sat/vB premium on a 168-vB spend).

Profile what-ifs (`vprof_whatif.txt`, NOT measured): 2D chain 2x -> -34.0%, 3x -> -45.4%; bases+matrix removed
-> -14.0% (upper bound); halving the total needs the chain 3.76x faster.

## v1.1 results (2026-11-28; supersede the corresponding v1.0 figures above)

* `btc.txt` section 4: a depth-0 P2MR output with leaf `<pk> OP_SQISIGN` is spent with 200 zero bytes or no
  signature (BIP-360: "If m = 0, succeed immediately"); the depth-1 output accepts only the owner's signature.
* `econ.txt`: additive worst case 3.65 MWU / 72,990 checks, 1.59 + 2.15 = 3.73 s and 1.59 + 1.86 = 3.45 s (factor
  1.6-1.7); full block 5,706 spends, 18.1 s (x86), 119.1 s (A76); hoarding 88,000 / 60,931 / 82,390 vB per block,
  11,864,160 vB/day = 0.119 BTC/day at 1 sat/vB; CPU-proportional weight 5,722-6,548 WU = 8.2-9.3x the real spend;
  SHRINCS spends also at depth 1 -> 5.5-6.5x stateful SHRINCS; signature-free leaf without (d) 419 WU, 1.7-2.4x.
* Worst-case junk (each rejw run with its own absolute time; v1.0's "104" mixed runs): 85 (run 1, BIP-340 from the
  Nov-6 session) and 117 (run 2, BIP-340 in the same session) BIP-340 verifications; 157-161 per core-second.
* `block_budget.txt`: opcode 0xd0; Def. 4.2 edge cases (i) decoding failure, (ii) other OP_SUCCESSx, (iii) depth-0
  P2MR tested; the third random-order mode of each block uses a half-warm cache (explains "R R A").
* `fee_market.txt`: rerun with 701 WU / 176 vB and SHRINCS at depth 1. Shadow price is zero whenever the budget is
  not binding at the optimum (high/5 %: ~951 SQIsign txs offered, 316 included, price 0).
* `variants32.txt`: at least 31 key-free alternative encodings per signature (30/30).
* Strong unforgeability: the SQIsign Round-3 specification (Sec. 8.4.2) states SQIsign cannot achieve it
  (auxiliary-isogeny freedom; De Feo, the-sqisign issue #18; Ray, ePrint 2026/1305). Canon / any canonical
  matrix encoding cannot fix that.
* Relay: peer discouragement removed as a mitigation (Bitcoin Core PR #33050); per-peer token bucket + global cap.

## v1.1 second round (2026-12-02)

* `econ.txt` (f), ECLIPSE, **cited factors applied to our measurements, public key assumed 83 B**: depth-1 P2MR spend
  707 WU / 177 vB; verification 6.35 ms = 216-249 BIP-340 (5.08 ms = 173-199 with a prepared key); Q = 250 for the
  same 1.59 s; worst-case block 1.63-1.73x; holding the budget 41,573 vB per block, 0.060 BTC/day; CPU-proportional
  weight 11,119-12,769 WU = 10.6-12.6x stateful SHRINCS; signing 9.6 ms x86, 2.8 s Cortex-M4 if the factor holds.
* Not measured: the ECLIPSE repository cited by the paper was not public on 2026-12-02.
* `check.txt`: 214 checks, ALL CLAIMS MATCH.
