# CHANGELOG — "SQIsign in Bitcoin: A Field Evaluation on Round 3, with Public Key Derivation"

Newest first. The errata appendix of v1.0 moved here in v1.1. Every number in the current paper is checked
against the raw outputs in `harness/`, `hdkit/` and `batch-kit-v3/raw/` by
`python3 harness/check_numbers.py paper/sqisign-btc-v142.tex` (219 checks, all match on 2026-12-04).

Current files: `paper/sqisign-btc-v142.{tex,pdf}`; code and raw data in this repository
(https://github.com/javierpmateos/sqisign-btc). The file names in the entries below v1.2 (`sqisign-btc-v10.tex`,
`sqisign-btc-v11.tex`, `sqisign-btc-fieldtests-*.zip`, ...) refer to earlier private snapshots and are kept as history.
Terminology: "batch verification" in v1.2–v1.3 was renamed "vectorized verification" in v1.4 (eight independent
verifications, not algebraic batch verification).

## v1.4.2 (2026-12-04): third review, ECLIPSE full text, full rerun, public package
### Main fix: the cost of occupying the budget
- **The issue, confirmed.** Under v1.4.1, edge rule (ii) of Def. 4.1 charged one unit to a leaf that also holds a still-unassigned OP_SUCCESSx, and nothing was verified. Example: the 2-byte leaf `OP_SUCCESS209 OP_SQISIGN`.
  - Cost of a 1-in/1-out spend at P2MR depth 1: 416 WU, against 701 WU for a real spend.
  - 500 of them in one 500-in/1-out transaction: 25,306 vB, against 60,931 vB.
  - These spends are non-standard, but a miner, or anyone who pays one directly, can include them. So the "cheapest valid construction" floor of §8 did not hold.
  - All figures come from `success_rule.py`. The same model reproduces the paper's existing figures (701 WU, 60,931 vB, 25,681 vB).
- **New rule (ii).** If the BIP-342 pre-scan of a leaf meets an unassigned OP_SUCCESSx, the leaf is outside the definition: cost 0, and (a), (d) and (i) do not apply. Nothing is verified, so nothing is counted.
  - The rule is static, because the pre-scan depends only on the leaf's bytes. It is cache-safe and is checked under assumevalid.
  - A future soft fork that assigns the opcode can count and verify these leaves; that only makes rules stricter.
  - With (d), every counted unit now needs an executed OP_SQISIGN whose signature verifies, so the 701 WU floor holds.
- **Alternatives rejected.** Forbidding OP_SQISIGN next to an unassigned OP_SUCCESSx, or giving (d) precedence, would make such leaves invalid forever. Keeping v1.4.1's rule keeps the cheap unit.
- **Tables updated.**
  - The block table: the "500 + 1 OP_SUCCESS209" row is now A under Def. 4.1 (marked †, from `success_rule.py`).
  - The leaf table: both rows (ii) now cost 0, with a new row for the 2-byte leaf.
  - The economics text explains which two rules support the floor.
- `success_rule.py` / `success_rule.txt` is a new self-contained script: decode, pre-scan, both rules, blocks, weights.

### Other points
- **Backup leaf.** Stated as wallet policy and descriptor policy, not a consensus guarantee: P2MR at depth 1 commits to a second leaf but cannot check what it contains.
- **NIST status.** SQIsign is one of nine third-round candidates. NIST expects the phase to last about two years, and candidacy is not selection.
- **HAWK.** Notes that its team withdrew it on July 29, 2026 (NIST).
- **SUF scope.** New explicit sentence: the variants are not an EUF-CMA break and change the wtxid, not the txid. The conclusion is that Round 3 does not meet the SUF-CMA requirement that OP_SQISIGN imposes.
- **CKDpub.** Described as an engineering experiment. The 300/300 results are functional, not related-key or unlinkability proofs.
- **Appendix B.** Lists what the synthetic model lacks: packages, RBF, CPFP, adaptive miners, real mempool data.
- BIP-360 was already cited as v0.12.1. No change.

### ECLIPSE (§9.2), rewritten from the full preprint (revision 2026-11-13)
- **Confirmed.** Public key 83 B, signature 206 B: the size assumed in v1.4.1 was right.
- **Strict canonical format.** Lemma 5 shows at most one accepted byte string per isogeny. This is the property §7 found missing in Round 3.
- **Proof scope, stated precisely.**
  - SUF-CMA in the random oracle model under Problem 4, an interactive assumption that is stronger than the one behind PRISM's existential unforgeability.
  - The membership test is idealised.
  - Left open by the paper: the quantum random oracle model, a theta-null-point fact used as stated, completeness of the verifier, and strong unforgeability under derived keys.
- **New consensus finding.** ECLIPSE draws its Miller–Rabin bases from the caller's random generator (t = 18 rounds at NIST-I). In Bitcoin that is a chain-split risk on crafted composite d. The paper itself says consensus needs deterministic bases and about λ = 128 rounds, which costs +44 % verification. The table now has a "consensus" column:
  - about 2.9× SQIsign verification (9.14 ms);
  - Q = 174;
  - 15,865–18,242 WU if CPU is priced in weight, which is 15.2–18.0× a stateful SHRINCS spend;
  - worst-case block 1.65–1.75× the all-Schnorr block.
  - All of these now come from `econ.py` section (f), not from hand arithmetic.
- The abstract, contributions, conclusion and limitations are updated accordingly.
- **CKDpub (iv).** Now cites ECLIPSE §9: randomisable keys with the key in the hash and domain-separated strings; SUF under derived keys is only sketched.
- **§6.10.** Whether vectorization carries over is untested. The chain plus pull-back is about half of ECLIPSE verification.
- **Code.** `eclipse-rs` is still not public (checked 2026-12-04), so nothing about ECLIPSE is measured by us.

### Full rerun and package (2026-12-04)
- The field-test kit was rerun from a fresh `nist-v3` clone with both patches (13/13 reference tests pass).
  - dmdc, reuse, negs, variants32, btc_witness, econ (a–e) and vprof_whatif are identical to the earlier runs.
  - The fee-market model matches to the 5th decimal.
  - fuzz and canon use fresh random signatures, so their counts vary (27 → 23 and 44 → 45 accepted flips, same bytes and bits). The paper now says so.
- The budget validator (`block_budget_sim.py`) implements the new rule (ii). Both budget tables are regenerated from it, and the † note is gone.
- `check_numbers.py` was updated for v1.4.2: 219 checks against the raw outputs, all match.
- The reproduction commands were fixed (patch paths; `build.sh` takes `S=`). The package was tested from scratch: clone, patch, build, run, check.
- Removed from the public package: the unsent disclosure draft and an internal prompt file.

### Disclosure and publication (2026-12-04)
- The note on the two verifier changes and the encoding variants was sent to the SQIsign team (contact@sqisign.org)
  on December 4, 2026, with `reference-diffs/change1-ladder.diff` and `change2-hash.diff`. `\disclosuredate` is set
  to that date, and §7 says so.
- References: the kit reference [Mat26] now points to this repository; a path in the reproduction commands
  (Appendix D) was fixed; this CHANGELOG, missing from the package, was added.

## v1.4.1 (2026-12-03): second review
- **§9.1 quotation, checked against the primary source.** The White House PDF of the joint statement reads "American SI companies". The statement defines "Super Intelligence (SI)", so "SI" is not a typo. v1.3's "AI" was the error. The quote is kept verbatim with a gloss: "American SI [super intelligence] companies".
- **Disclosure placeholder removed.** `\disclosuredate` is now empty by default, and the text then says that the report is pending and has not been sent. Once the note is sent, set `\def\disclosuredate{<date>}` and the sentence switches to "were sent … on <date>". Both branches were compiled and checked.
- **Change 2 (hash) reworded.** The shortcut is proposed for the verification path only, because `hash_to_challenge` is also called when signing. The note gives the exact justification: C = 1 in verification, which `protocols_verify` already asserts.
- **Minimal diffs against `nist-v3` (6d01770)** for both changes: `reference-diffs/change1-ladder.diff` (+14/−14) and `change2-hash.diff` (+47/−8). With both applied, the 42 functional and KAT tests of the reference build pass on all three levels (`ctest -E "ct|bench"`).
- **Fuzzer class 13 relabelled** "matrix entries swapped", which is what the code does. The raw outputs from v1.4 keep the old label, and the README says so.
- **§8 Deployment path:** adds the December 3, 2026 statement by nine Bitcoin developers (proposals by end of January 2027) and Corallo's follow-up recommending SLH-DSA/SHRINCS in tapscript. Cited to the X posts.
- **Note to the SQIsign team:** adds section 3 on the encoding-level variants (bit 197, R ↦ [1+2^196]R, S ↦ −S; what a stricter range check closes and what still needs sign canonicalisation; framed as trivial instances of §8.4.2), the reworded change 2 and the attached diffs. The note is still not sent.

## v1.4 (2026-12-03): response to external review; 1,000,000-input differential fuzz
### Fixed
- **Def. 4.1, BIP-342 budget:** new step 6 decrements the per-input sigops budget by 50 (same as a Schnorr check), with a rationale paragraph: a 325-byte witness gives a budget of 375, so CPU-proportional charging (5,400–6,200) cannot be expressed there; the CPU bound is the per-block Q.
- **Requirement 4.3:** restated as standard SUF-CMA.
- **Non-activation argument:** new paragraph "Why size-preserving malleability still blocks activation" (MINIMALIF precedent, wtxid / package relay, scope: encoding variants measured on reference code; auxiliary reroute is a toy only).
- **Attack citations:** Wes26 marked heuristic; Delgado (unconditional p^{1/3}) and Udovenko (unconditional p^{2/5}) cited separately and correctly; [W+22] annotated (317×10^6 qubits / 1 h; 13×10^6 / 1 day).
- **Q arithmetic:** presented as 2.04–2.35 s explicitly; Mertens approximation replaced by the exact product (75.9 %).
- **§8.1 design (2):** where 160 comes from (80,000 / 500) and the parity range.
- **CKDpub caveat:** domain separation item and contrast with ECLIPSE randomisable keys (abstract-only source flagged as such, not used for conclusions).
- **NSA/CISA/ONCD:** primary URLs, quote corrected, new reference for the PQC statement. ECLIPSE revision pinned (2026-11-13). BIP-360 depth-0 rule re-checked against v0.12.0.
- **"Batch verification" renamed "vectorized verification"** throughout, with a sentence distinguishing it from algebraic batch verification (BIP-340).
- **128-bit ladder:** algebraic argument that iterations 128–383 never change X1 (same field representation, every input).
- **Abstract** rewritten (~200 words); "What changed since v0.9" moved to an appendix.
- Bibliography URLs no longer overflow (xurl).

### New
- **§6.10 "Consensus-split risk and differential fuzzing":** 1,000,000 inputs (8 seeds × 125,000), 13 mutation classes, ~25 % unmodified, mixed batches of eight. Reference accepted 285,652 and rejected 714,348; **0 disagreements**. Accepted mutants are explained (byte replaced by itself, same key, swap a=b, bits 196–197 encoding variants at 33.9 %). Limitations bullet: random fuzzing does not prove equivalence; structured search of masked paths and independent review still needed.
- Kit v3: `batchv/fuzz.c`, `raw/fuzz/seed11..18.txt`, `FUZZ=<n>` option in `run_all.sh`.

### Still open at the time (author's decision)
- `\disclosuredate` placeholder ([YYYY-MM-DD]) in §8: the note to the SQIsign team had not been sent (sent 2026-12-04; see v1.4.2).

## v1.3 (2026-12-03): complete 8-lane vectorized verifier
- Sec. 6.10 rewritten: a complete 8-lane AVX-512 IFMA batch verifier (batch_verify8) replaces the 2D-chain-only
  port. 5.07-5.13x per signature (median of 15 alternating rounds, three runs, one on a fresh checkout with the
  kit); agrees with the reference on 200/200 valid and 1,000/1,000 mixed inputs; 8,600 + 8,000 intermediate values
  and 400 bi-scalar results identical; worst-case bound checker, 3.0 M checks, 0 violations. Table 10 rebuilt.
- New paragraphs: how divergence is handled (traced bi-scalar control flow, masks), what made it fast (code size,
  IFMA Montgomery fold), two changes for the reference verifier (128-bit challenge ladder; skip inverting C = 1 in
  the hash), and what this changes (Q ~ 2,500 under batched validation at the same 1.59 s, not a calibration:
  adversarial worst case unanalysed).
- Abstract, contribution 7, conclusion, limitations and Appendix A updated. Appendix C points at batch-kit-v2.
- New reference: Costello-Smith, ePrint 2017/212 (Algorithm 9).
Raw outputs behind the new numbers: sqisign-btc-batch-kit-v2.zip, raw/.

## v1.2 (2026-12-03): first vectorization results
- New Sec. 6.10 "Batch verification: eight signatures in lockstep" with Table 10 (measured, bit-exact on 200 real
  signatures): 2D chain 3.30x faster, verification 1.91x with only the 2D chain batched; ~3x total marked as projection.
- Abstract: one sentence on batch verification. Contributions: item 7.
- Sec. 9.1: paragraph "Assumption diversity" (Anthropic lattice papers of Nov 30, NSA/CISA/ONCD advisory of Dec 2,
  Trail of Bits analysis, HAWK result of July); 4 new references.
- Limitations: batch bullet replaces "batch or vectorized verification would relax every option".
- Appendix A: links the hypothetical 3.76x to the measured 3.30x. Conclusion: one sentence.
- Appendix C: check_numbers.py now points at v12 tex; batch kit command added.
- Added \label{sec:outputs}.
Note: check_numbers.py does not know the new figures; their raw outputs are in sqisign-btc-batch-kit.zip (raw/).

## v1.1, second round (2026-12-02)

| Change | Source / raw file |
|---|---|
| §7.2 quotes §8.4.2 of the Round-3 specification in full, verbatim; abstract, contributions, §7.3 and conclusion state that OP_SQISIGN cannot be activated with Round-3 SQIsign as specified | `harness/spec_8_4_2.txt` (pdftotext of the specification; checked by `check_numbers.py`) |
| New §9.2 "ECLIPSE as an alternative" with Table 12: 206 B signature, P2MR depth-1 spend 707 WU / 177 vB (public key assumed 83 B), verification 6.35 ms = 216–249 BIP-340 (5.08 ms = 173–199 with a prepared key), Q = 250 for the same 1.59 s, worst-case block 1.63–1.73×, holding the budget 0.060 BTC/day, CPU-proportional weight 11,119–12,769 WU = 10.6–12.6× stateful SHRINCS and 2.31–2.66× stateless, option C ≤ 721 units = 5.8–6.7 % of fair, signing 9.6 ms x86 / 2.8 s Cortex-M4 if the factor holds | ePrint 2026/2312, current abstract (revision 2026-11-13); `harness/eclipse_cited.txt`; `econ.py` section (f) → `econ.txt`. **Cited, not measured** |
| ECLIPSE not measured on this machine | the repository cited for the artifact (`github.com/anchorlabsinc/prism-rs`) returned "Repository not found" on 2026-12-02; no other public code found; the PDF returns HTTP 403 |
| ePrint 2026/2508 (Kim et al., power analysis on Round-3 signing, key recovery from quaternion leakages) added to §6.2 (hardware wallets) and to the limitations; constant-time quaternion routines (ePrint 2025/2192) cited as related | abstracts only; not reproduced |
| `\disclosurestatus` removed; replaced by a neutral note with `\disclosuredate` (placeholder `[YYYY-MM-DD]` until the note is actually sent) | — |
| `DISCLOSURE-sqisign-team.md` rewritten: the variants are trivial, bit-level instances (no new isogeny) of the non-SUF property stated in §8.4.2; no request for a canonical encoding. **Draft, not sent** (superseded: the note sent on 2026-12-04 is the one in v1.4.2) | — |
| Paper dated December 2026; 24 pages (body 18) | — |

Not applied as given, after verification:

* The request gave ECLIPSE as "signing 2.3× faster, verification 2× (1.7× with a prepared key), formal proof
  pending". The current abstract (2026-11-13) says signing is **2.6×** faster, verification **costs** twice as much
  (it is slower, not faster), **1.6×** with the key prepared once, and that strong unforgeability **is proved** in
  the ROM under PRISM's Problem 4. The 2.3× / deferred-proof wording matches an earlier revision. v1.1 uses the
  current figures and mentions the earlier ones.

## v1.0 → v1.1, point by point (independent review, `REVIEW-independiente-v10.md`)

| Review point | v1.0 | v1.1 | Where |
|---|---|---|---|
| B1 depth-0 P2MR | 669 WU single-leaf P2MR used throughout | removed; minimal valid construction = depth 1 with backup leaf (701 WU); all tables and figures recomputed; depth-0 rule in Background; "without (d)" leaf at depth 1 (419 WU); SHRINCS comparison spends also at depth 1 (5.5–6.5×, not the reviewer's 5.6–6.7) | §2.2, §4, §6, §8; `btc_witness.py`, `econ.py`, `fee_market_sim.py` |
| B2 P2TR | deployment option | pre-quantum / transitional only; needs a separate soft fork disabling the key path | §2.2, §4.3, Table 2 |
| B3 opcode | 0xbb (BIP-443 CCV) | 0xd0 (OP_SUCCESS208), with the assignment registry cited | §4.1, refs; `btc_witness.py`, `block_budget_sim.py`, `hd_wallet_demo.py` |
| B4 Requirement 4.3 | canonical encoding from the designers | SUF-CMA of the encoded scheme; Round 3 fails it per spec §8.4.2; Ray's reroute with its cost | §4.2, §7 |
| B5 Theorem 5.3 | non-injective PRF input | injective ⟨m, r⟩, counterexample, HKDF term, BIP-340 aux_rand / RFC 6979 / Aranha et al. | §5 |
| B6 trilemma | "trilemma" | trade-off; (b) defined without weight; multidimensional fees, MAX_BLOCK_SIGOPS_COST, adjusted vsize | §8.1 |
| B7 edge cases | undefined | rules (i)–(v) in Def. 4.2; (i)–(iii) tested | §4.2; `block_budget_sim.py` |
| B8 semantics | "OP_CHECKSIG semantics" | CHECKSIGVERIFY-type, differences justified | §4.1 |
| B9 peer penalties | disconnect/discourage | per-peer token bucket + global rate cap; Core PR #33050 | §6.9 |
| B10 "104" | mixed runs | 85–117 from two runs, each with its own time; abstract uses VM ratios only | §6.9; `rejw_wsl_r2.txt`, `schnorr_reject_r2.txt` |
| B11 shadow price | "zero until demand exceeds the budget" | zero when the constraint is not binding; mix stated; LP dual | App. B |
| B12 public derivation | overstated | toned down; requires Basso et al.; ksig for children | §4.4, §9 |
| B13 Q on x86 | Q = 500 proposed | provisional until measured on ARM (not measured: no device) | §6.7, §9 |
| B14 "R R A" | unexplained | third random-order mode with a half-warm cache; no race | §6.8 |
| B15 disclosure | red placeholder | kept in the first round as requested; replaced in the second round by a dated neutral note | §7 |
| C1 | CRQC dates from resource estimates | GRI 2024 timeline report | §1 |
| C2 | "at least 15" | at least 31 (960/960) | abstract, §7.1; `variants32.py` |
| C3 | "AVX-512 Xeon" | BMI2/ADX, no AVX | §6.1 |
| C4 | KeyGen Mcycles "—" | 23.6 | Table 1 |
| C5 | 3.46 s | 3.45 s | §6.7 |
| C6 | "30–31 %" | kept (1.32–1.38 ms / 4.42 ms); reviewer used rounded 1.3 ms | §6.9 |
| C7 | 6.25 | kept (mean of per-repetition premiums); table regenerated | App. B |
| C8 | "no early exit" | "no early exit for well-formed input" | §6.9 |
| C9 | static counting only | legacy/v0 static, tapscript per-input budget | §6.8 |
| C10 | "scaled linearly" | SMT noted; 4-core figures marked extrapolated | §6.7 |
| C11 | auditing with ksig | requires sk and ksig | §5 |
| C12 | SLH-DSA "tens of seconds" | pqm4 cycle counts | §6.2 |
| C13 | [Unc26] without authors; weak sources | author added; weak sources marked | refs |
| C14 | I[16,32) silent | stated; every 128-bit t is a valid challenge (code checked) | §4.4 |
| C15 | option C asserted | argued | §8 |
| C16 | "cheapest construction consensus allows" | corrected per B1 | Table 13 |
| C17 | §8.1 duplicate of App. A | removed | — |
| C18 | Background | depth-0 and leaf-version rules added | §2.2 |
| C19 | cache key | wtxid + flags | §6.8 |
| C20 | relay | mempool policy, RBF, cluster linearization, adjusted vsize analogue | §6.9, §8.1 |
| E | abstract | section E adapted: corrected figures, CHECKSIGVERIFY, depth ≥ 1, 31 encodings, non-SUF (deviates from E: no "strongly unforgeable encoding from the designers", since the spec rules it out) | abstract |
| F | 33 pp., TOC, errata appendix | no TOC; errata here; §6.9/§6.10 merged; synthetic fee market and BIP-340 rejection to appendices; limitations merged (22 pp. after round 1, 24 after round 2) | whole paper |

## v1.1 (2026-11-28) — response to the independent review of v1.0

| v1.0 | v1.1 | Reason |
|---|---|---|
| "669 WU single-leaf P2MR" spend; single-leaf P2MR used for the full-block, additive worst-case, hoarding and fee-market figures | Only P2MR of depth ≥ 1 is used; minimal valid construction = SQIsign leaf + backup leaf, 701 WU / 176 vB | BIP-360 v0.12.1 (since v0.12.0, 2026-06-18): depth-0 trees are anyone-can-spend, "If m = 0, succeed immediately". Reproduced in `btc_witness.py` (section 4): a depth-0 output is spent with 200 zero bytes or no signature |
| Full block 5,979 spends / 19.0 s (x86), 124.8 s (A76) | 5,706 spends / 18.1 s (x86), 119.1 s (A76) | depth ≥ 1 (`econ.txt` (e)) |
| Additive worst case: 3.67 MWU, 73,310 checks, 1.59 + 2.16 = 3.74 s / 1.59 + 1.87 = 3.46 s | 3.65 MWU, 72,990 checks, 1.59 + 2.15 = 3.73 s / 1.59 + 1.86 = 3.45 s; factor still 1.6–1.7 | depth ≥ 1; 3.46 was a rounding slip (exact 3.45) |
| Hoarding: 84,000 / 56,931 / 78,390 vB per block; 11,288,160 vB/day = 0.113 BTC/day at 1 sat/vB; 5.7–8.4 % of a block | 88,000 / 60,931 / 82,390 vB; 11,864,160 vB/day = 0.119 BTC/day; 6.1–8.8 % | depth ≥ 1 |
| CPU-proportional weight 8.6–9.8× the real spend (8.2–9.3× with backup) | 8.2–9.3× | depth ≥ 1 |
| SHRINCS comparison spends at depth 0 (1,015 / 983 / 4,771 / 4,931 / 6,212 WU); ratio 5.6–6.7× stateful; break-even 5,288–6,113 B; option C ≤ 689 units | SHRINCS also at depth 1 (1,047 / 1,015 / 4,803 / 4,963 / 6,244 WU); 5.5–6.5×; break-even 5,256–6,081 B; ≤ 721 units (11.6–13.4 % of fair) | a depth-0 SHRINCS leaf is anyone-can-spend too (not recomputed by the reviewer) |
| Signature-free "without (d)" leaf: 387 WU, 21,681–48,500 vB, 1.7–2.6× cheaper | depth 1: 419 WU, 25,681–52,500 vB, 1.7–2.4× cheaper | the old leaf was depth 0 |
| Def. 4.2 silent on depth-0 P2MR | Edge rule (iii): depth-0 leaves are not executed (BIP-360) and cost 0; not redefined | review B1/B7 |
| OP_SQISIGN = OP_SUCCESS187 (0xbb) | OP_SUCCESS208 (0xd0) | 0xbb is BIP-443 OP_CHECKCONTRACTVERIFY (and closed BIP-345 OP_VAULT). Assigned: 126 (BIP-347), 0xbb (443; 345), 0xbc (345), 0xbd (346), 0xbe tentative (449), 0xcb (349), 0xcc (348), 0xcd (442), 0xce (446); BIP-441 uses leaf version 0xc2. Harness, `block_budget_sim.py`, `hd_wallet_demo.py` updated and re-run |
| P2TR with NUMS internal key presented as a deployment option | P2TR only as a pre-quantum / transitional option; post-quantum only after a separate soft fork disabling the key path [Ruf25] | Shor attacks the tweaked output key |
| "OP_CHECKSIG semantics" | CHECKSIGVERIFY-type, differences justified (empty sig fails; unknown key lengths fail; key_version = 0x02) | review B8 |
| Def. 4.2 without edge cases | (i) decoding failures, (ii) other OP_SUCCESSx (BIP-342 success wins over (d), unit still counted), (iii) depth 0, (iv) assumevalid, (v) key_version = 0x02; (i)–(iii) tested in `block_budget_sim.py` | review B7 |
| Requirement 4.3: canonical encoding with uniqueness proof from the SQIsign team | Requirement: SUF-CMA of the encoded scheme; Round-3 SQIsign does not meet it | SQIsign Round-3 spec §8.4.2: "SQIsign cannot achieve strong unforgeability"; De Feo, the-sqisign issue #18; Ray, ePrint 2026/1305 (auxiliary reroute, O(ℓ) isogenies + one theta chain when a small ℓ divides 2^f − q) |
| "every Round-3 signature we produced admits at least 15 alternative encodings" | every signature tested admits at least 31 (16 variants × ±S; 960/960 verified on 30 signatures, `variants32.txt`) | review C2 |
| Theorem 5.3 for F(dom ‖ pk ‖ m ‖ r) | injective encoding ⟨m, r⟩ (length prefixes; plain concatenation suffices for 32-byte m and \|r\| ∈ {0, 32}); HKDF hybrid term when ksig and seed_kg share the master seed; related work BIP-340 aux_rand, RFC 6979, Aranha et al. 2020 | review B5: the old statement was false for variable-length m |
| "compactness trilemma" | trade-off within weight-only pricing; (b) defined without reference to weight; alternatives: separate fee dimension (EIP-1559/4844, multidimensional fees), MAX_BLOCK_SIGOPS_COST, policy-only adjusted vsize | review B6 |
| Relay mitigation "disconnect and discourage the peer" | removed; per-peer token bucket + global verification-rate cap | Bitcoin Core PR #33050 (merged 2025-08-12, milestone 30.0) removed discouragement for consensus-invalid txs |
| Headline "about 104 BIP-340 verifications" per worst-case junk input | 85–117 (each `rejw` run with its own absolute time; run 2 timed BIP-340 in the same session); abstract keeps only VM ratios | 104 mixed the rejw ratio with the reject.txt absolute time (review B10) |
| Shadow price "zero until SQIsign demand exceeds the budget" | zero when the budget constraint is not binding at the optimum (high/5 %: ~970 SQIsign txs offered, budget not binding); mix stated (rest 70 % Schnorr / 30 % SHRINCS by count); premium described as an LP dual | review B11 |
| Public derivation "the only compact one compatible with today's wallet architecture", "mutually unlinkable keys" | toned down; deployment requires the construction of Basso et al.; ksig for children specified | review B12 |
| Q = 500 proposed | Q = 500 provisional until measured on ARM | review B13 |
| Table 6 "R R A" unexplained | third random-order mode had a half-warm cache; no race | review B14 |
| "AVX-512 Xeon" | broadwell build uses scalar x86-64 asm with BMI2/ADX, no AVX | review C3 |
| KeyGen Mcycles "—" | 23.6 | review C4 |
| "1.3 ms, i.e. 30–31 % of a valid chain" | "1.32–1.38 ms, 30–31 %" (kept: 1320.81/4421.69 = 29.9 %, 1362–1375/4421.69 = 30.8–31.1 %; the reviewer's 29 % used the rounded 1.3 ms) | review C6 |
| SLH-DSA "tens of seconds" from a mailing-list post | pqm4: SPHINCS+-SHA2-128s-simple 7,658 Mcycles per signature on Cortex-M4 | review C12 |
| [Unc26] without authors | José Luis Delgado | review C13 |
| CRQC dates attributed to resource estimates | timeline: GRI Quantum Threat Timeline Report 2024 (≈34 % within a decade, optimistic reading) | review C1 |
| 33 pages, table of contents, errata appendix | 22 pages (24 after the second round), no TOC, errata here | review F |

Not changed after verification:

* C7 (Table 15 "6.25" vs "6.26"): the premium column is the mean of per-repetition premiums (6.254), not the ratio
  of means (1,051/168 = 6.256); the fee-market table was regenerated anyway for 701 WU / 176 vB.
* C6: see above.

## Revisions within v1.0 (November 2026)

| Earlier v1.0 draft | Revision | Reason |
|---|---|---|
| Canon "collapses all observed variants" | Canon is a candidate known to be incomplete | S → −S on Canon-fixed signatures: distinct, Canon-fixed, accepted 300/300 |
| OP_SQISIGN step 5 enforces Canon | Requires the canonical encoding of the SQIsign specification (superseded in v1.1 by the SUF-CMA requirement) | a consensus rule cannot rest on an empirically incomplete form |
| Budget Q = 500 only; any number of executions per input | At most one verification per input; filling the budget needs 500 inputs | one input could exhaust the budget for 542 vB |
| SHRINCS 548 B stateful; stateless "3–8 KB", 4,500 B representative | ≈580 / 548 B stateful; ≈4,336 / 4,496 / 5,777 B stateless | Blockstream post and draft BIP |
| Rejection stages inferred from code order | Measured with verify-profile.patch | |
| — | Verification profile; rejection cost; subliminal channel of hedged signing; public derivation | new sections |
| Budget keeps worst case below the Taproot worst case | Budget is additive: worst case grows ≈1.6–1.7× | |
| Schnorr baseline 25.2 µs ("upper bound"); ratio 125.9 | 25.5–29.4 µs; ratio 108–124 | native libsecp256k1 is the slower build |
| Budget charged when OP_SQISIGN executes | Counted statically per input whose leaf contains OP_SQISIGN, plus "must verify" | consensus split with a script cache |
| Rejection costs "about half"; penalized peer ≈4.1 ms | Worst case is a full verification (wrong message, stage 6) | rejw run |
| Budget "caps SQIsign at 8.4 % of transactions" | caps verifications | |
| Multi-key leaves allowed | one SQIsign key per leaf | static count |
| Title "SQIsign-BTC: Compact Post-Quantum Signatures for Bitcoin" | current title | the paper evaluates, it does not propose activation |

## v0.9 → v1.0

| v0.9 | v1.0 | Reason |
|---|---|---|
| Leaf `OP_SQISIGN`, pk in witness, empty final stack | Leaf `<pk> OP_SQISIGN`, pushes result | fails BIP-342; patched variant commits to no key |
| σ = (j(E_com), R), KLPT response | σ = (E_aux, M_chl, chl, hints) | v0.9 described Round-1 SQIsign |
| pk 64 B, sig 148 B | pk 83 B, sig 200 B | Round-3 parameters |
| Verify 1.5 ms | 3.17 ms measured | |
| 630 WU, 6,349 tx/block | 701 WU (669 WU single-leaf P2MR, withdrawn in v1.1) | real bytes, corrected leaf |
| Quota 500 ⇒ 0.75 s | 1.59 s; budget derived from the Schnorr worst case | measured |
| Commitment 43.6 % of signing | 28.6 % | measured |
| Hardware wallet 1–3 s | ≈7.3 s at 168 MHz | official Cortex-M4 cycles |
| DMDC derives j(E_com) via HKDF; birthday term | derives the 48-byte signing seed; no birthday term | a hash output is not a j-invariant |
| No-Fallback Theorem | withdrawn; backup leaf mandatory | the backup exists in case the everyday scheme breaks |
| Commitment Pool Protocol | removed | superseded by H-DMDC |
| ERP classical cost p^{1/2} | p^{1/3+o(1)} algorithms exist | |
| SHRINCS 324 B | 548 B stateful, 48 B pk | current draft |
| Trezor Model T as Cortex-M7 | not used | unverified attribution |
