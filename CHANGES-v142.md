# SQIsign-BTC v1.4.2: changes since v1.4.1 (third review)

## Main fix: the cost of occupying the budget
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

## Other points
- **Backup leaf.** Stated as wallet policy and descriptor policy, not a consensus guarantee: P2MR at depth 1 commits to a second leaf but cannot check what it contains.
- **NIST status.** SQIsign is one of nine third-round candidates. NIST expects the phase to last about two years, and candidacy is not selection.
- **HAWK.** Notes that its team withdrew it on July 29, 2026 (NIST).
- **SUF scope.** New explicit sentence: the variants are not an EUF-CMA break and change the wtxid, not the txid. The conclusion is that Round 3 does not meet the SUF-CMA requirement that OP_SQISIGN imposes.
- **CKDpub.** Described as an engineering experiment. The 300/300 results are functional, not related-key or unlinkability proofs.
- **Appendix B.** Lists what the synthetic model lacks: packages, RBF, CPFP, adaptive miners, real mempool data.
- BIP-360 was already cited as v0.12.1. No change.

## ECLIPSE (§9.2), rewritten from the full preprint (revision 2026-11-13)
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

## Full rerun and package (2026-12-04)
- The field-test kit was rerun from a fresh `nist-v3` clone with both patches (13/13 reference tests pass).
  - dmdc, reuse, negs, variants32, btc_witness, econ (a–e) and vprof_whatif are identical to the earlier runs.
  - The fee-market model matches to the 5th decimal.
  - fuzz and canon use fresh random signatures, so their counts vary (27 → 23 and 44 → 45 accepted flips, same bytes and bits). The paper now says so.
- The budget validator (`block_budget_sim.py`) implements the new rule (ii). Both budget tables are regenerated from it, and the † note is gone.
- `check_numbers.py` was updated for v1.4.2: 219 checks against the raw outputs, all match.
- The reproduction commands were fixed (patch paths; `build.sh` takes `S=`). The package was tested from scratch: clone, patch, build, run, check.
- Removed from the public package: the unsent disclosure draft and an internal prompt file.

## Not changed (needs the author)
- **Disclosure.** `\disclosuredate` is still empty, so the text says the disclosure is pending. The note has not been sent.
