#!/usr/bin/env python3
"""Quota economics for SQIsign-BTC (paper Secs. 4.1-4.2, 6.7, 6.10, 8.3-8.4). All measured inputs are parsed from the raw outputs in this kit;
weights use the same BIP-141 serializer as btc_witness.py (tx_weight). No SQIsign calls: pure arithmetic.
Usage: python3 econ.py > econ.txt"""
import json, os, re
from btc_witness import tx_weight, push, cs, OP_SQISIGN

HERE = os.path.dirname(os.path.abspath(__file__))
rd = lambda f: open(os.path.join(HERE, f)).read()

# ---- measured inputs (raw outputs) ----
t_sqi_ms = float(re.search(r"^verify\s+median\s+([\d.]+) ms", rd("bench.txt"), re.M).group(1))           # 3.173
# BIP-340 baseline, same session as the hdkit runs (../hdkit/baseline.txt): native libsecp256k1 build and the
# libsecp256k1 bundled in coincurve. The native build is the SLOWER one, so the cost ratio is a range, not a bound.
bl = open(os.path.join(HERE, "..", "hdkit", "baseline.txt")).read()
t_sch_native = float(re.search(r"^schnorrsig_verify\s*,\s*([\d.]+)", bl, re.M).group(1))                 # 29.4 (min)
t_sch_bundled = float(re.findall(r"coincurve us/verify ([\d.]+)", bl)[-1])                               # 25.5
BASELINES = (("native", t_sch_native), ("bundled", t_sch_bundled))
t_sch_us = t_sch_bundled                   # coincurve on the VM: used only for the cross-machine factor in (c)
btc = json.load(open(os.path.join(HERE, "btc_results.json")))
# v1.1: the only valid P2MR construction has depth >= 1 (BIP-360 v0.12.1: depth-0 trees are anyone-can-spend, the script
# is never executed). The minimal one is the SQIsign leaf plus one sibling (the mandatory backup leaf): 701 WU.
p2mr = btc["<pk> OP_SQISIGN, P2MR +1 backup leaf"]
CTRL1 = 1 + 32                             # P2MR control block at depth 1
Q, MWU, SIGOP = 500, 4_000_000, 50          # quota; block weight; BIP-342 units per signature check
base_wu = p2mr["base"] * 4

print("== inputs (from bench.txt, ../hdkit/baseline.txt, btc_results.json) ==")
print(f"SQIsign verify {t_sqi_ms} ms | BIP-340 verify {t_sch_native} us native libsecp256k1, {t_sch_bundled} us bundled "
      f"(coincurve) | P2MR spend {p2mr['wu']} WU / {p2mr['vb']} vB "
      f"(depth 1: SQIsign leaf + backup leaf; depth 0 is anyone-can-spend) | non-witness {p2mr['base']} B = {base_wu} WU | Q = {Q}")

# ---- budget derivation and the additive worst case (Sec. 6.7) ----
print("\n== budget: Schnorr worst case, Q bound, and the additive worst case ==")
for lab, ts in BASELINES:
    n_max = MWU // SIGOP
    t_schnorr_block = n_max * ts / 1e6
    q_bound = t_schnorr_block * 1000 / t_sqi_ms
    rest_checks = (MWU - Q * p2mr["wu"]) / SIGOP
    t_sqi_part = Q * t_sqi_ms / 1000
    t_rest = rest_checks * ts / 1e6
    print(f"[{lab}] all-Schnorr block: {n_max} checks x {ts} us = {t_schnorr_block:.2f} s | Q <= {q_bound:.0f}")
    print(f"[{lab}] {Q} SQIsign P2MR spends ({Q*p2mr['wu']} WU) + remaining {(MWU-Q*p2mr['wu'])/1e6:.2f} MWU of checks "
          f"({rest_checks:.0f}): {t_sqi_part:.2f} + {t_rest:.2f} = {t_sqi_part+t_rest:.2f} s vs {t_schnorr_block:.2f} s "
          f"-> factor {(t_sqi_part+t_rest)/t_schnorr_block:.2f}")

# ---- (a) fair weight, BIP-342 style, for both baselines ----
for lab, t_sch in BASELINES:
  r = t_sqi_ms * 1000 / t_sch
  units = SIGOP * r
  print(f"\n== (a) [{lab}, {t_sch} us] CPU charged like BIP-342 sigops (budget = 50 + witness bytes; one check = 50 units) ==")
  print(f"cost ratio SQIsign/Schnorr         = {r:.1f}")
  print(f"fair units per SQIsign check       = 50 x {r:.1f} = {units:.0f}")
  for name, row in (("P2MR depth 1", p2mr),):
    wit_needed = max(row["wit"], units - SIGOP)
    wu = base_wu + wit_needed
    print(f"{name:15s}: witness must be >= {wit_needed:.0f} B (actual {row['wit']}) -> {wu:.0f} WU / {wu/4:.0f} vB "
          f"({wu/row['wu']:.1f}x the real spend)")
  units_quota = MWU / Q
  print(f"for reference, quota Q={Q} == {units_quota:.0f} units per check -> P2MR spend {base_wu + units_quota - SIGOP:.0f} WU")

  # SHRINCS spends with the same serializer: leaf <pk:48> OP_CHECKSHRINCS (50 B), P2MR control block at depth 1 (33 B):
  # a depth-0 SHRINCS leaf is anyone-can-spend under BIP-360 v0.12.1 exactly like a depth-0 SQIsign leaf.
  # pk = 48 B per the draft BIP (the Blockstream post gives no pk size). Sizes are cited, not measured; CPU NOT charged.
  shr_leaf = push(bytes(48)) + bytes([0xd1])          # opcode byte irrelevant for weight
  def spend(sig_len, sib=1): return tx_weight([bytes(sig_len), shr_leaf, bytes(1 + 32 * sib)])
  SHR = (("stateful ~580 B [Blockstream post, checkshrincs26]", 580),
         ("stateful 548 B minimum [draft BIP, shrincsbip26]", 548),
         ("stateless ~4,336 B, 2^32 budget [Blockstream post]", 4336),
         ("stateless ~4,496 B, 2^40 budget [Blockstream post]", 4496),
         ("stateless 5,777 B [draft BIP]", 5777))
  print("SHRINCS P2MR spends (sizes cited; CPU NOT charged, hash-based verification not measured here):")
  W = {}
  for label, s_ in SHR:
      b_, w, wu, vb, _ = spend(s_); W[s_] = wu
      print(f"  {label:52s} witness {w:5d} B  {wu:5d} WU  {vb:5d} vB")
  fair_p2mr = base_wu + max(p2mr["wit"], units - SIGOP)
  for s_ in (580, 548, 4336, 4496, 5777):
      print(f"fair SQIsign P2MR / SHRINCS {s_} B spend = {fair_p2mr/W[s_]:.2f}")
  lo, hi = 1, 20000
  while lo < hi:
      mid = (lo + hi) // 2
      if spend(mid)[2] >= fair_p2mr: hi = mid
      else: lo = mid + 1
  print(f"break-even: SHRINCS stateless sig of {lo} B weighs as much as a fairly-charged SQIsign P2MR spend ({fair_p2mr:.0f} WU)")

  # ---- option C: largest per-check charge u (BIP-342 units) that keeps a SQIsign P2MR spend no heavier than SHRINCS ----
  print("\n== option C: discount needed for SQIsign to stay no heavier than SHRINCS ==")
  for s_ in (580, 4336):
      u = W[s_] - base_wu + SIGOP            # spend weight = base_wu + (u - 50) once u - 50 exceeds the real witness
      print(f"vs SHRINCS {s_} B ({W[s_]} WU): charge <= {u} units/check = {100*u/units:.1f}% of fair ({units:.0f}) "
            f"-> discount {100*(1-u/units):.1f}%  [= {u/SIGOP:.1f} Schnorr-equivalents vs {r:.1f} measured]")

# ---- (b) cost of filling the quota ----
rates = (1, 5, 20, 100)
def row(label, vb):
    print(f"  {label:58s} {vb:9,d} vB  " + "  ".join(f"{vb*f:,d} sat @{f}" for f in rates)
          + "   (" + ", ".join(f"{vb*f/1e8:.6f}" for f in rates) + " BTC)")
wit_in = p2mr["wit"] - 2                          # per-input witness (tx_weight's wit includes 2 marker/flag bytes)
def multi_vb(n_in, n_out):                        # one tx, n_in P2MR SQIsign inputs, n_out P2MR outputs (34-B spk)
    base = 4 + len(cs(n_in)) + n_in * 41 + len(cs(n_out)) + n_out * (8 + 1 + 34) + 4
    return -(-(4 * base + 2 + n_in * wit_in) // 4)
print(f"\n== (b) cost to occupy all Q={Q} executions of one block, rule A: at most ONE OP_SQISIGN execution per input ==")
print("  -> filling the quota needs Q inputs, each carrying a valid 200-B signature")
row("500 separate 1-in/1-out P2MR spends (UTXOs recycled)", Q * p2mr["vb"])
row(f"one tx, {Q} P2MR inputs, 1 output (one-shot: consumes {Q} UTXOs)", multi_vb(Q, 1))
sus = multi_vb(Q, Q)
row(f"one tx, {Q} inputs, {Q} outputs (sustained: recycles UTXOs)", sus)
row("  sustained, per day (144 blocks)", 144 * sus)
row("  one-shot, per day (144 blocks; needs 72,000 fresh UTXOs)", 144 * multi_vb(Q, 1))
print(f"  share of a 1,000,000 vB block: one-shot {100*multi_vb(Q,1)/1e6:.1f}%, sustained {100*sus/1e6:.1f}%, "
      f"separate spends {100*Q*p2mr['vb']/1e6:.1f}%")
print("  a miner fills the quota in its own block at no fee (opportunity cost only).")
_, _, wu_bare, vb_bare, _ = tx_weight([bytes(200), bytes(83), bytes([OP_SQISIGN]), bytes(CTRL1)])
print(f"  cheapest valid construction with a real signature: P2MR depth 1 <pk> OP_SQISIGN {p2mr['wu']} WU / {p2mr['vb']} vB "
      f"(= P2TR single leaf, which is not post-quantum); bare leaf OP_SQISIGN with pk in the witness (commits to no key) "
      f"{wu_bare} WU / {vb_bare} vB")
print(f"  {Q} verifications vs a block of homogeneous depth-1 P2MR SQIsign spends ({p2mr['tpb']:,d} per 4 MWU): "
      f"{100*Q/p2mr['tpb']:.1f}% of that block's capacity; a block of {Q} one-input txs can still be 100% SQIsign")
print("\n-- for the record: before rule A (Def. 4.1 without a per-input limit) --")
rep = push(bytes(83)) + bytes([0x6e, OP_SQISIGN, 0x69]) * (Q - 1) + bytes([OP_SQISIGN])
_, w_rep, wu_rep, vb_rep, _ = tx_weight([bytes(200), rep, bytes(CTRL1)])
row(f"one input, {Q} execs: <pk> (OP_2DUP OP_SQISIGN OP_VERIFY)x{Q-1} OP_SQISIGN", vb_rep)
print("\n-- option B (fair BIP-342-style charge, no quota needed) --")
for lab, t_sch in BASELINES:
    units = SIGOP * t_sqi_ms * 1000 / t_sch
    wu_fair = Q * (base_wu + units - SIGOP)
    row(f"[{lab}] fair charge ({units:.0f} units/exec), 500 spends", int(round(wu_fair / 4)))
    print(f"  -> [{lab}] fair charge: {Q} executions need {wu_fair:,.0f} WU = {100*wu_fair/MWU:.0f}% of the block weight")

# ---- (c) rejection cost ratios (reject.txt, schnorr_reject.txt; same machine) ----
def med(txt, label):
    return float(re.search(re.escape(label) + r"\s+median\s+([\d.]+)", txt).group(1))
rj, sr = rd("reject.txt"), rd("schnorr_reject.txt")
v, g, c = med(rj, "valid signature (accept)"), med(rj, "garbage passing cheap checks"), med(rj, "challenge: 1 bit flipped")
sv, ss = med(sr, "valid signature (accept)"), med(sr, "s (bytes 32-63): 1 bit flipped")
in_sqi = 41 + (p2mr["wit"] - 2)                                        # outpoint+scriptSig len+seq, + input witness
in_sch = 41 + (btc["Schnorr P2TR key-path (baseline)"]["wit"] - 2)
print("\n== (c) rejection cost (reject.txt / schnorr_reject.txt, same machine) ==")
print(f"garbage/valid = {g/v:.3f}   challenge-flip/valid = {c/v:.3f}")
print(f"SQIsign valid / Schnorr valid = {v/sv:.1f}   SQIsign garbage / Schnorr invalid(s) = {g/ss:.1f}")
print(f"garbage rejections per core-second (this machine) = {1e6/g:.0f}")
print(f"scaled to the VM's 3.173 ms valid verify: garbage ~ {g/v*t_sqi_ms:.2f} ms -> {1e3/(g/v*t_sqi_ms):.0f} per core-second")
print(f"bytes per input: SQIsign P2MR {in_sqi} B, Schnorr key path {in_sch} B")
print(f"CPU per relayed byte: SQIsign garbage {g/in_sqi:.2f} us/B, Schnorr invalid {ss/in_sch:.2f} us/B, ratio {(g/in_sqi)/(ss/in_sch):.1f}")
print(f"machine factor vs VM: SQIsign valid {v/1000/t_sqi_ms:.2f}x, Schnorr valid {sv/t_sch_us:.2f}x")

# ---- (c2) worst-case rejection, per run, each with its OWN absolute time (v1.1; v1.0 mixed the rejw ratio with the
# absolute valid time of the reject.txt run, giving "104"). Pairs: (rejw run, BIP-340 run of the closest session).
RUNS = (("run 1 (2026-11-27)", "rejw_wsl.txt", "schnorr_reject.txt"),
        ("run 2 (2026-11-28, same session)", "rejw_wsl_r2.txt", "schnorr_reject_r2.txt"))
def rw_row(txt, label):
    m = re.search(re.escape(label) + r"\s+median\s+([\d.]+).*?median/valid-median ([\d.]+)\s+per-iteration ratio median ([\d.]+)", txt)
    return float(m.group(1)), float(m.group(2)), float(m.group(3))
print("\n== (c2) worst-case rejection (rejw runs; each ratio and absolute time from its own run) ==")
W2 = []
for lab, frw, fsr in RUNS:
    rw, srx = rd(frw), rd(fsr)
    t_val = rw_row(rw, "valid signature (accept)")[0]
    t_msg, r_msg, pi_msg = rw_row(rw, "message 1 bit flipped")
    _, r_key, _ = rw_row(rw, "another user's key"); _, r_chl, _ = rw_row(rw, "challenge byte altered")
    s_inv = med(srx, "s (bytes 32-63): 1 bit flipped")
    W2.append(dict(t_msg=t_msg, r_msg=r_msg, s_inv=s_inv, n_bip=t_msg / s_inv, per_s=1e6 / t_msg,
                   vm_ms=r_msg * t_sqi_ms, usB=t_msg / in_sqi, sch_usB=s_inv / in_sch))
    w = W2[-1]
    print(f"[{lab}] valid {t_val:.0f} us | wrong message {t_msg:.0f} us ({r_msg:.3f}, per-iteration {pi_msg:.3f}) | "
          f"another key {r_key:.3f} | altered challenge {r_chl:.3f}")
    print(f"[{lab}] BIP-340 invalid(s) {s_inv:.2f} us ({fsr}) -> worst-case junk = {w['n_bip']:.0f} BIP-340 verifications; "
          f"{w['per_s']:.0f} per core-second; VM-scaled {w['vm_ms']:.2f} ms -> {1e3/w['vm_ms']:.0f} per core-second; "
          f"{w['usB']:.1f} us/B vs Schnorr {w['sch_usB']:.2f} us/B, ratio {w['usB']/w['sch_usB']:.0f}")
rng_ = lambda k, nd=0: f"{min(x[k] for x in W2):.{nd}f}-{max(x[k] for x in W2):.{nd}f}"
print(f"RANGE over runs: BIP-340 equivalents {rng_('n_bip')} | per core-second {rng_('per_s')} | VM-scaled ms {rng_('vm_ms', 2)} "
      f"| wrong-message ratio {rng_('r_msg', 3)} | per-byte ratio "
      f"{min(x['usB']/x['sch_usB'] for x in W2):.0f}-{max(x['usB']/x['sch_usB'] for x in W2):.0f}")

# ---- (b2) static rule WITHOUT item (d) of Def. 4.2 (discarded alternative): a unit is charged for a leaf that CONTAINS OP_SQISIGN, executed or not.
# Cheapest consensus-valid way to consume one unit: leaf OP_0 OP_IF OP_SQISIGN OP_ENDIF OP_1 (5 B), no signature.
dummy = bytes([0x00, 0x63, OP_SQISIGN, 0x68, 0x51])
_, w_d, wu_d, vb_d, _ = tx_weight([dummy, bytes(CTRL1)])        # P2MR depth 1 (depth 0 would cost 0 units: not executed)
wit_d = w_d - 2
def multi_vb_w(n_in, n_out, wit_per_in):
    base = 4 + len(cs(n_in)) + n_in * 41 + len(cs(n_out)) + n_out * (8 + 1 + 34) + 4
    return -(-(4 * base + 2 + n_in * wit_per_in) // 4)
print(f"\n== (b2) STATIC rule: cheapest consensus-valid unit = leaf OP_0 OP_IF OP_SQISIGN OP_ENDIF OP_1 ({len(dummy)} B), "
      f"P2MR depth 1, no signature ==")
print(f"  1-in/1-out spend: witness {w_d} B, {wu_d} WU / {vb_d} vB (vs {p2mr['wu']} WU / {p2mr['vb']} vB with a real signature)")
d_sep, d_one, d_sus = Q * vb_d, multi_vb_w(Q, 1, wit_d), multi_vb_w(Q, Q, wit_d)
row("500 separate 1-in/1-out dummy-leaf spends", d_sep)
row("one tx, 500 dummy-leaf inputs, 1 output (one-shot)", d_one)
row("one tx, 500 dummy-leaf inputs, 500 outputs (sustained)", d_sus)
row("  sustained, per day (144 blocks)", 144 * d_sus)
print(f"  vs real-signature constructions: separate {Q*p2mr['vb']/d_sep:.2f}x, one-shot {multi_vb(Q,1)/d_one:.2f}x, "
      f"sustained {sus/d_sus:.2f}x cheaper; share of a 1,000,000 vB block: {100*d_one/1e6:.1f}% / {100*d_sus/1e6:.1f}% / {100*d_sep/1e6:.1f}%")

# ---- (d) verify profile (vprof.txt; patched build, same machine as reject.txt but a different run) ----
vp = rd("vprof.txt")
stg = {k: float(re.search(rf"\n\s+{k} [^\n]*?median\s+([\d.]+)", vp).group(1)) for k in range(1, 7)}
tot = float(re.search(r"total \(stage 1 start \.\. 6 end\)\s+median\s+([\d.]+)", vp).group(1))
def fst(label): return float(re.search(re.escape(label) + r".*?time in failing stage median\s+([\d.]+)", vp).group(1))
chain = stg[5]
print("\n== (d) verify profile (vprof.txt) ==")
for lab in ("challenge: 1 bit flipped", "garbage passing cheap checks", "E_aux: from another signature",
            "E_aux: random A coefficient", "pk: another user's valid key"):
    print(f"{lab:32s}: fails after {fst(lab):8.2f} us in the 2D chain = {100*fst(lab)/chain:.0f}% of a valid chain ({chain:.2f} us)")
print(f"pk: random A coefficient        : fails after {fst('pk: random A coefficient'):.2f} us in stage 3 = "
      f"{100*fst('pk: random A coefficient')/stg[3]:.0f}% of a valid challenge isogeny ({stg[3]:.2f} us)")
recon = stg[1] + stg[2] + stg[3] + stg[4] + fst("challenge: 1 bit flipped")
print(f"reconstructed challenge-flip rejection = stages 1-4 + in-chain time = {recon:.0f} us = {recon/tot:.3f} of valid "
      f"(direct timing in reject.txt: {c/v:.3f})")
print(f"stages 3+4 (paid before the chain) = {stg[3]+stg[4]:.0f} us = {100*(stg[3]+stg[4])/tot:.1f}% of valid")

# ---- (e) worst-case validation table (Table "validation"): x86 measured, Cortex-A76 from official cycles at 2.4 GHz ----
A76_MCYC, A76_GHZ = 50.1, 2.4                     # official optimized verify, Cortex-A76 [sqisignweb]; clock assumed
t_a76_ms = A76_MCYC / A76_GHZ
kg = float(re.search(r"^keygen\s+median\s+([\d.]+) ms", rd("bench.txt"), re.M).group(1))
print("\n== (e) worst-case SQIsign validation per block (1 core; 4 cores = linear extrapolation, NOT measured) ==")
for lab, t_ms in (("x86 (this work)", t_sqi_ms), (f"Cortex-A76 @ {A76_GHZ} GHz (official cycles)", t_a76_ms)):
    for what, n_ in ((f"budget Q={Q}", Q), ("full block of depth-1 P2MR spends", p2mr["tpb"])):
        print(f"{lab:40s} {what:36s} {n_:6d} verifies  1 core {n_*t_ms/1000:7.2f} s  4 cores {n_*t_ms/4000:6.2f} s")
print(f"A76/x86 verify cycles (official): {A76_MCYC}/12.1 = {A76_MCYC/12.1:.1f}")
print(f"KeyGen at the 2.7 GHz TSC: {kg} ms x 2.7 = {kg*2.7:.1f} Mcycles")

# ---- (f) ECLIPSE (ePrint 2026/2312) as a drop-in: figures CITED from eclipse_cited.txt, NOT measured here ----
# Relative factors from the paper's own session are applied to OUR measured SQIsign times; that the factors carry
# over to this machine (and to Cortex-M4) is an assumption. Prepared-key verification only helps a key verified
# repeatedly; a P2MR output key is normally verified once, so the unprepared factor is the relevant one for a block.
ec = dict(l.split() for l in rd("eclipse_cited.txt").splitlines() if l and not l.startswith("#"))
E_SIG, E_PK = int(ec["SIG_BYTES"]), int(ec["PK_BYTES"])
E_DET = float(ec["DET_VERIFY_MULT"])
E_SGN, E_VF, E_VFP = float(ec["SIGN_SPEEDUP"]), float(ec["VERIFY_COST_FACTOR"]), float(ec["VERIFY_COST_FACTOR_PREPARED"])
leaf_e = push(bytes(E_PK)) + bytes([OP_SQISIGN])
_, wit_e, wu_e, vb_e, tpb_e = tx_weight([bytes(E_SIG), leaf_e, bytes(CTRL1)])
_, _, wu_chk, _, _ = tx_weight([bytes(200), push(bytes(83)) + bytes([OP_SQISIGN]), bytes(CTRL1)])
assert wu_chk == p2mr["wu"], (wu_chk, p2mr["wu"])          # same serializer reproduces the 701-WU SQIsign spend
t_sign_ms = float(re.search(r"^sign\s+median\s+([\d.]+) ms", rd("bench.txt"), re.M).group(1))
print(f"\n== (f) ECLIPSE (cited: sig {E_SIG} B, pk {E_PK} B, sign {E_SGN}x faster, verify {E_VF}x / {E_VFP}x prepared; "
      f"consensus profile x{E_DET:.4f} for deterministic lambda-round Miller-Rabin) ==")
print(f"P2MR depth-1 spend with backup leaf: witness {wit_e} B, {wu_e} WU / {vb_e} vB (SQIsign {p2mr['wu']} WU / {p2mr['vb']} vB, "
      f"+{wu_e - p2mr['wu']} WU); {tpb_e:,d} per 4 MWU (SQIsign {p2mr['tpb']:,d})")
print(f"signing on this x86 core: {t_sign_ms} / {E_SGN} = {t_sign_ms/E_SGN:.1f} ms; Cortex-M4 168 MHz if the factor held: "
      f"1233.3 Mc / {E_SGN} = {1233.3/E_SGN:.0f} Mc = {1233.3/E_SGN/168:.1f} s (SQIsign {1233.3/168:.1f} s)")
for PNAME, PVF in (("published", E_VF), ("consensus", E_VF * E_DET)):
    print(f"-- profile: {PNAME} (verify factor {PVF:.3f}) --")
    for f_, tag in ((PVF, "unprepared"), (PVF * E_VFP / E_VF, "prepared pk")):
        t_e = t_sqi_ms * f_
        rr = [t_e * 1000 / ts for _, ts in BASELINES]
        qb = [MWU // SIGOP * ts / 1e6 * 1000 / t_e for _, ts in BASELINES]
        print(f"[{tag}] verify {t_e:.2f} ms = {min(rr):.0f}-{max(rr):.0f} BIP-340 verifications | Q bound from the Schnorr "
              f"worst case {min(qb):.0f}-{max(qb):.0f} | same 1.59-s time budget as Q={Q} SQIsign: Q = {Q/f_:.0f}")
    for lab, ts in BASELINES:
        u_e = SIGOP * t_sqi_ms * PVF * 1000 / ts
        fair_e = base_wu + max(wit_e - 2, u_e - SIGOP)
        print(f"[{lab}] fair units {u_e:.0f} -> fair spend {fair_e:.0f} WU ({fair_e/wu_e:.1f}x the real spend); "
              f"/ SHRINCS stateful 1047 WU = {fair_e/W[580]:.2f}, / 1015 WU = {fair_e/W[548]:.2f}; "
              f"/ SHRINCS stateless 4803 WU = {fair_e/W[4336]:.2f}")
        u_c = W[580] - base_wu + SIGOP
        print(f"[{lab}] option C vs SHRINCS 580 B: charge <= {u_c} units = {100*u_c/u_e:.1f}% of fair ({u_e:.0f})")
    Qe = round(Q / PVF) if PNAME != "published" else int(Q / PVF)
    sus_e = multi_vb_w(Qe, Qe, wit_e - 2)
    print(f"filling Q={Qe} ECLIPSE verifications: separate spends {Qe*vb_e:,d} vB = {100*Qe*vb_e/1e6:.1f}% of a block; "
          f"sustained (one tx, {Qe} in/{Qe} out) {sus_e:,d} vB = {100*sus_e/1e6:.1f}%, {144*sus_e:,d} vB/day = "
          f"{144*sus_e/1e8:.3f} BTC/day at 1 sat/vB (SQIsign Q={Q}: {sus:,d} vB, {144*sus/1e8:.3f} BTC/day)")
    w_rest = (MWU - Qe * wu_e) / SIGOP
    for lab, ts in BASELINES:
        tb = MWU // SIGOP * ts / 1e6
        tt = Qe * t_sqi_ms * PVF / 1000 + w_rest * ts / 1e6
        print(f"[{lab}] additive worst case with Q={Qe}: {Qe*t_sqi_ms*PVF/1000:.2f} + {w_rest*ts/1e6:.2f} = {tt:.2f} s "
              f"vs {tb:.2f} s -> factor {tt/tb:.2f}")
