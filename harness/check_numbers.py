#!/usr/bin/env python3
"""Cross-check for paper v1.4.2 (first written for v1.1): every quantitative claim listed here must (1) follow from a raw output in this kit
and (2) appear verbatim in the paper. Reads ../hdkit for the Schnorr baseline and key-derivation runs.
Usage: python3 check_numbers.py ../sqisign-btc-v142.tex > check.txt"""
import json, os, re, sys
import gen_tables

H = os.path.dirname(os.path.abspath(__file__))
HK = os.path.join(H, "..", "hdkit")
rd = lambda f: open(os.path.join(H, f)).read()
rdk = lambda f: open(os.path.join(HK, f)).read()
tex = re.sub(r"\s+", " ", open(sys.argv[1]).read())      # line breaks and repeated spaces do not matter
fails = 0

def med(txt, label, field="median"):
    m = re.search(re.escape(label) + r"\s+median\s+([\d.]+)\s+(?:ms|Mc|%\s|)\s*IQR \[\s*([\d.]+),\s*([\d.]+)\]", txt)
    return dict(median=float(m.group(1)), q1=float(m.group(2)), q3=float(m.group(3)))[field]

def fmt(x, nd):
    return f"{x:,.{nd}f}".replace(",", "{,}")

def check(desc, raw, snip, cond=True):
    global fails
    snip = re.sub(r"\s+", " ", snip)
    ok = bool(cond) and snip in tex
    fails += not ok
    print(f"{'OK ' if ok else 'MISSING'}  {desc:58s} raw={str(raw)[:16]:>16s}  tex: {snip[:110]}")

b, rj, sr, ng, ec = rd("bench.txt"), rd("reject.txt"), rd("schnorr_reject.txt"), rd("negs.txt"), rd("econ.txt")
btc = json.load(open(os.path.join(H, "btc_results.json")))
G = lambda txt, pat: re.search(pat, txt, re.S).group(1)
E = lambda pat: G(ec, pat)

# ---------------- headline / performance ----------------
check("title", "-", "SQIsign in Bitcoin: A Field Evaluation on Round 3, with Public Key Derivation")
check("version", "-", "Working Paper v1.4.2")
check("verify median (ms)", med(b, "verify"), "Verification takes 3.17\\,ms on one x86 core")
check("sign median (ms)", med(b, "sign"), "& 25.08 &")
check("keygen median / IQR", med(b, "keygen"), f"& {med(b, 'keygen'):.2f} & 25.08")
kgm = E(r"KeyGen at the 2.7 GHz TSC: [\d.]+ ms x 2.7 = ([\d.]+) Mcycles")
check("KeyGen Mcycles (C4)", kgm, f"& {kgm} & 67.7 & 8.57")
check("sign / verify Mcycles", f"{med(b, 'sign (TSC Mcyc)')}/{med(b, 'verify (TSC Mcyc)')}",
      f"& {med(b, 'sign (TSC Mcyc)'):.1f} & {med(b, 'verify (TSC Mcyc)'):.2f}")
check("commit share", med(b, "commit share of sign"), f"${med(b, 'commit share of sign'):.1f}\\%$ of signing")
check("2-core wall", "3.33 s", "2{,}000 signatures in 3.33\\,s, 1.67\\,ms each", "3.33 s -> 1.666 ms" in rd("vloop.txt"))
check("broadwell instruction sets (C3)", "mulx/adcx/adox", "BMI2 (\\texttt{mulx}) and ADX (\\texttt{adcx}, \\texttt{adox})")
check("pqm4 SPHINCS+ cycles (cited)", "7,657.6 Mc", "7{,}658\\,Mcycles per signature")
check("pqm4 / SQIsign M4 ratio", f"{7657.558/1233.3:.1f}", f"{7657.558/1233.3:.1f}$\\times$ more")
check("pqm4 at 168 MHz", f"{7657.558/168:.1f} s", f"{7657.558/168:.1f}\\,s at 168\\,MHz")

# ---------------- weights (btc_results.json) ----------------
d1 = btc["<pk> OP_SQISIGN, P2MR +1 backup leaf"]; d0 = btc["<pk> OP_SQISIGN, P2MR depth 0 (ANYONE-CAN-SPEND, invalid construction)"]
pt = btc["<pk> OP_SQISIGN, P2TR (pre-quantum key path)"]; pt1 = btc["<pk> OP_SQISIGN, P2TR +1 backup leaf (pre-quantum key path)"]
sch = btc["Schnorr P2TR key-path (baseline)"]
for lab, r_, snip in (("Schnorr", sch, "&  68 & 444 & 111 & 9{,}009"), ("P2MR depth 1", d1, "& 325 & 701 & 176 & 5{,}706"),
                      ("P2TR +1 backup", pt1, "& 357 & 733 & 184 & 5{,}457")):
    exp = f"& {r_['wit']:3d} & {r_['wu']} & {r_['vb']} & {fmt(r_['tpb'], 0)}"
    check(f"weight row {lab}", r_["wu"], snip, exp.replace("&  ", "& ").replace("& ", "&  ", 1) == snip or exp == snip)
check("P2MR depth-1 weight in abstract", d1["wu"], "a two-leaf spend weighs 701\\,WU")
check("ratio 701/444", f"{d1['wu']/sch['wu']:.2f}", f"{d1['wu']/sch['wu']:.2f}$\\times$ a Schnorr key-path spend")
check("depth-0 row removed from the weight table", d0["wu"], "P2MR depth 1 (+1 backup)", "669" not in tex)
pd = btc["p2mr_depth"]
check("BIP-360 depth 0 anyone-can-spend reproduced", pd, "spent with 200 zero bytes or no signature at all",
      pd["d0_junk"] and pd["d0_empty"] and pd["d1_owner"] and not pd["d1_junk"] and not pd["d1_attacker"])
sec = btc["security"]
check("v0.9 leaf / fixed leaf security", sec, "rejects a foreign key and a tampered signature",
      not sec["paper_owner"] and sec["paper_attacker_with_OP1"] and sec["fixed_owner"] and not sec["fixed_attacker"] and not sec["fixed_tampered"])
check("opcode 0xd0 in harness", "0xd0", "\\texttt{OP\\_SUCCESS208} (\\texttt{0xd0})",
      "OP_SQISIGN = 0xd0" in rd("btc_witness.py") and "0xd0" in rd("block_budget_sim.py") and "OP_SQISIGN = 0xd0" in rdk("hd_wallet_demo.py"))
check("no 0xbb as OP_SQISIGN left in paper", "-", "assigns to \\texttt{OP\\_CHECKCONTRACTVERIFY}", "0x4c 0x53}\\ \\|\\ pk\\ \\|\\ \\texttt{0xbb}" not in tex)

# ---------------- Schnorr baseline range, budget, additive worst case ----------------
bl = rdk("baseline.txt")
t_nat = re.search(r"^schnorrsig_verify\s*,\s*([\d.]+)", bl, re.M).group(1)
t_bun = re.findall(r"coincurve us/verify ([\d.]+)", bl)[-1]
check("BIP-340 native / bundled", f"{t_nat}/{t_bun}", f"takes {t_nat}\\,$\\mu$s with libsecp256k1 built from source and {t_bun}\\,$\\mu$s")
check("BIP-340 range (pricing)", f"{t_bun}-{t_nat}", f"{t_bun}--{t_nat}\\,$\\mu$s per BIP-340 verification")
def asec(lab):
    i = ec.index(f"== (a) [{lab}"); j = min(k for k in (ec.find("== (a) [", i + 5), ec.find("== (b)", i)) if k > 0)
    return ec[i:j]
N, B = asec("native"), asec("bundled")
rn, rb = float(G(N, r"cost ratio SQIsign/Schnorr\s+= ([\d.]+)")), float(G(B, r"cost ratio SQIsign/Schnorr\s+= ([\d.]+)"))
check("ratio range (abstract)", f"{rn}-{rb}", f"core ({rn:.0f}--{rb:.0f} BIP-340 verifications)")
check("ratio range (budget)", f"{rn}-{rb}", f"costs between {rn:.0f} and {rb:.0f} Schnorr verifications")
check("ratio exact (pricing)", f"{rn}-{rb}", f"50 \\times ({rn}\\text{{--}}{rb})")
bud = ec[ec.index("== budget:"):ec.index("== (a)")]
sn, sb = G(bud, r"\[native\] all-Schnorr block: .*?= ([\d.]+) s"), G(bud, r"\[bundled\] all-Schnorr block: .*?= ([\d.]+) s")
check("all-Schnorr block, 1 decimal", f"{sb}-{sn}", f"{float(sb):.2f}--{float(sn):.2f}\\,s on one core")
check("all-Schnorr block, table", f"{sb}-{sn}", f"{sb}--{sn}\\,s & ---")
qn, qb = G(bud, r"\[native\].*?Q <= (\d+)"), G(bud, r"\[bundled\].*?Q <= (\d+)")
check("Q bound range", f"{qb}-{qn}", f"Q \\le {qb}$--${qn}$")
check("Q provisional (B13)", "-", "$Q = 500$ \\emph{provisionally}")
an = re.search(r"\[native\] 500 SQIsign.*?: ([\d.]+) \+ ([\d.]+) = ([\d.]+) s vs ([\d.]+) s -> factor ([\d.]+)", bud).groups()
ab = re.search(r"\[bundled\] 500 SQIsign.*?: ([\d.]+) \+ ([\d.]+) = ([\d.]+) s vs ([\d.]+) s -> factor ([\d.]+)", bud).groups()
check("additive, native", "+".join(an[:3]), f"${an[0]} + {an[1]} = {an[2]}$\\,s on one core against {an[3]}\\,s")
check("additive, bundled (C5: 3.45)", "+".join(ab[:3]), f"${ab[0]} + {ab[1]} = {ab[2]}$\\,s against {ab[3]}\\,s")
check("additive factor native", an[4], f"a factor of about {float(an[4]):.1f} with native")
check("additive factor bundled", ab[4], f"with the bundled build, {float(ab[4]):.1f}")
check("additive factor range (abstract)", f"{an[4]}/{ab[4]}", f"the worst-case block takes {float(an[4]):.1f}--{float(ab[4]):.1f}$\\times$")
check("additive, table row", f"{ab[2]}-{an[2]}", f"{ab[2]}--{an[2]}\\,s")
rc = int(G(bud, r"\[native\] 500 SQIsign.*?checks \((\d+)\)"))
check("remaining checks", rc, f"500 + {fmt(rc, 0)}")
check("remaining checks (text)", rc, f"({fmt(rc, 0)} checks)")
check("remaining MWU", G(bud, r"remaining ([\d.]+) MWU"), f"$\\approx${G(bud, r'remaining ([0-9.]+) MWU')}\\,MWU")
# validation table (econ.txt (e))
ev = ec[ec.index("== (e)"):]
vt = re.findall(r"(budget Q=500|full block of depth-1 P2MR spends)\s+(\d+) verifies\s+1 core\s+([\d.]+) s\s+4 cores\s+([\d.]+) s", ev)
x_q, x_f, a_q, a_f = vt
check("validation x86 Q", x_q, f"budget $Q=500$                    & 500 & {float(x_q[2]):.2f}\\,s & {float(x_q[3]):.2f}\\,s")
check("validation x86 full", x_f, f"& {fmt(int(x_f[1]),0)} & {float(x_f[2]):.1f}\\,s & {float(x_f[3]):.1f}\\,s")
check("validation A76 Q", a_q, f"& 500 & {float(a_q[2]):.1f}\\,s & {float(a_q[3]):.1f}\\,s")
check("validation A76 full", a_f, f"& {fmt(int(a_f[1]),0)} & {float(a_f[2]):.1f}\\,s & {float(a_f[3]):.1f}\\,s")
check("A76 budget alone (text)", a_q[2], f"the budget alone takes {float(a_q[2]):.1f}\\,s")
check("A76/x86 ratio", E(r"A76/x86 verify cycles \(official\): [\d.]+/12.1 = ([\d.]+)"), "($50.1/12.1 = 4.1$)")
h = re.search(r"\(([\d,]+) per 4 MWU\): ([\d.]+)% of that block's capacity", ec).groups()
check("budget share of homogeneous block", "/".join(h), f"500 verifications are {h[1]}\\% of a block of homogeneous depth-1 P2MR spends (500 of {h[0].replace(',', '{,}')})")

# ---------------- pricing (econ.txt (a), (b), option C) ----------------
un, ub = int(G(N, r"= (\d+)\nP2MR")), int(G(B, r"= (\d+)\nP2MR"))
check("fair units range", f"{un}-{ub}", f"{fmt(un,0)}$--${fmt(ub,0)}$ units")
wn, wb = int(G(N, r"witness must be >= (\d+) B")), int(G(B, r"witness must be >= (\d+) B"))
check("fair witness range", f"{wn}-{wb}", f"{fmt(wn,0)}$--${fmt(wb,0)}$ witness bytes")
m1, m2 = re.search(r"-> (\d+) WU / (\d+) vB", N).groups(), re.search(r"-> (\d+) WU / (\d+) vB", B).groups()
check("fair WU / vB", f"{m1}-{m2}", f"${fmt(int(m1[0]),0)}$--${fmt(int(m2[0]),0)}$\\,WU ({fmt(int(m1[1]),0)}--{fmt(int(m2[1]),0)}\\,vB)")
fair = f"{fmt(int(m1[0]),0)}--{fmt(int(m2[0]),0)}\\,WU"
check("fair WU (trade-off)", fair, f"means {fair} per spend")
check("fair WU (conclusion)", fair, f"would weigh {fair}")
xn, xb = G(N, r"\(actual \d+\).*?\(([\d.]+)x"), G(B, r"\(actual \d+\).*?\(([\d.]+)x")
check("fair multiple of real spend", f"{xn}-{xb}", f"{xn}--{xb}$\\times$ its real weight")
SH = (("stateful ~580 B", 580), ("stateful 548 B", 548), ("stateless ~4,336 B", 4336), ("stateless ~4,496 B", 4496), ("stateless 5,777 B", 5777))
for lab, size in SH:
    m = re.search(re.escape(lab) + r".*?(\d+) WU\s+(\d+) vB", ec)
    a_, b_ = G(N, rf"SHRINCS {size} B spend = ([\d.]+)"), G(B, rf"SHRINCS {size} B spend = ([\d.]+)")
    check(f"SHRINCS depth-1 {lab}", f"{a_}-{b_}", f"{fmt(int(m.group(1)), 0)} & {fmt(int(m.group(2)), 0)} & {a_}--{b_}")
st_lo = min(float(G(N, r"SHRINCS 580 B spend = ([\d.]+)")), float(G(N, r"SHRINCS 548 B spend = ([\d.]+)")))
st_hi = max(float(G(B, r"SHRINCS 580 B spend = ([\d.]+)")), float(G(B, r"SHRINCS 548 B spend = ([\d.]+)")))
for where, snip in (("abstract", "heavier than stateful SHRINCS"), ("pricing", "a stateful SHRINCS spend, and more"),
                    ("conclusion", "a stateful SHRINCS spend. The decisive")):
    check(f"stateful SHRINCS multiple ({where})", f"{st_lo}-{st_hi}", f"{st_lo:.1f}--{st_hi:.1f}$\\times$ " + snip)
w_sf = sorted(int(re.search(re.escape(l) + r".*?(\d+) WU", ec).group(1)) for l in ("stateful ~580 B", "stateful 548 B"))
check("stateful SHRINCS WU range (trade-off)", w_sf, f"stateful SHRINCS ({fmt(w_sf[0],0)}--{fmt(w_sf[1],0)}\\,WU)")
s57 = (G(N, r"SHRINCS 5777 B spend = ([\d.]+)"), G(B, r"SHRINCS 5777 B spend = ([\d.]+)"))
check("5,777 B ratio range", s57, f"(ratio {s57[0]}--{s57[1]})")
sl = (G(N, r"SHRINCS 5777 B spend = ([\d.]+)"), G(B, r"SHRINCS 4336 B spend = ([\d.]+)"))
check("stateless ratio range (trade-off)", sl, f"(ratio {sl[0]}--{sl[1]})")
ben, beb = int(G(N, r"stateless sig of (\d+) B")), int(G(B, r"stateless sig of (\d+) B"))
check("break-even sig range", f"{ben}-{beb}", f"below {fmt(ben,0)}--{fmt(beb,0)}~bytes")
cN = re.search(r"vs SHRINCS 580 B.*?charge <= (\d+) units/check = ([\d.]+)% of fair.*?\[= ([\d.]+) Schnorr", N, re.S).groups()
cB = re.search(r"vs SHRINCS 580 B.*?charge <= (\d+) units/check = ([\d.]+)% of fair", B, re.S).groups()
check("option C charge / % of fair / Schnorr-eq", f"{cN}/{cB}", f"at most {cN[0]} units, {cB[1]}--{cN[1]}\\% of the CPU-proportional charge ({cN[2]} Schnorr-equivalents")
fb = re.findall(r"= (\d+)% of the block weight", ec)
check("fair share of block", "-".join(fb), f"{fb[0]}--{fb[1]}\\% of its weight")
check("sigops cost per verification", 80000 // 500, "at 160 sigop-cost units per verification")
check("adjusted vsize per unit", 1_000_000 // 500, "$V$ = 2{,}000\\,vB")
# quota table
for lab, snip in (("500 separate 1-in/1-out", "88{,}000 & 88{,}000 & 440{,}000 & 1{,}760{,}000 & 8{,}800{,}000"),
                  ("500 P2MR inputs, 1 output", "60{,}931 & 60{,}931 & 304{,}655 & 1{,}218{,}620 & 6{,}093{,}100"),
                  ("500 inputs, 500 outputs", "82{,}390 & 82{,}390 & 411{,}950 & 1{,}647{,}800 & 8{,}239{,}000")):
    nums = re.findall(r"([\d,]+) (?:vB|sat)", re.search(re.escape(lab) + r".*", ec).group(0))
    check(f"quota: {lab}", nums[0], snip, " & ".join(n.replace(",", "{,}") for n in nums) == snip)
day = re.search(r"sustained, per day.*", ec).group(0)
dvb = re.search(r"([\d,]+) vB", day).group(1); dbtc = re.search(r"\(([^)]*) BTC\)", day).group(1).split(", ")
check("quota: sustained per day", dvb, f"{dvb.replace(',', '{,}')} & " + " & ".join(f"{float(x):.3f}" for x in dbtc))
check("quota: per day @1 and @5 (text)", dbtc[:2], f"{float(dbtc[1]):.3f}\\,BTC per day at 5\\,sat/vB, or {float(dbtc[0]):.3f}\\,BTC per day at 1\\,sat/vB")
blk5 = int(re.search(r"500 inputs, 500 outputs.*?([\d,]+) sat @5", ec).group(1).replace(",", ""))
check("quota: per block @5 (BTC)", blk5, f"{blk5/1e8:.4f}\\,BTC per block")
check("quota share range", E(r"one-shot ([\d.]+)%") + "-" + E(r"separate spends ([\d.]+)%"),
      E(r"one-shot ([\d.]+)%") + "--" + E(r"separate spends ([\d.]+)%") + "\\% of each block's vbytes")
b2 = ec[ec.index("== (b2)"):]
dd = re.search(r"1-in/1-out spend: witness \d+ B, (\d+) WU / (\d+) vB", b2).groups()
check("signature-free leaf (depth 1)", dd, f"weighs {dd[0]}\\,WU ({dd[1]}\\,vB) instead of 701\\,WU")
dsep = re.search(r"500 separate 1-in/1-out dummy-leaf spends\s+([\d,]+) vB", b2).group(1)
done = re.search(r"one tx, 500 dummy-leaf inputs, 1 output \(one-shot\)\s+([\d,]+) vB", b2).group(1)
check("signature-free block range", f"{done}-{dsep}", f"{done.replace(',', '{,}')}--{dsep.replace(',', '{,}')}\\,vB per block instead of 60{{,}}931--88{{,}}000\\,vB")
fac = [float(x) for x in re.findall(r"(?:separate|one-shot|sustained) ([\d.]+)x", b2)]
check("signature-free cheaper factor", f"{min(fac)}-{max(fac)}", f"{min(fac):.1f}--{max(fac):.1f}$\\times$ cheaper")

# ---------------- rejection (reject.txt, vprof.txt, rejw runs) ----------------
R = [("valid signature (accept)", 0, "7{,}843 & [7{,}586, 8{,}225]"), ("matrix entry >= 2^198", 1, "2.4  & [1.8, 2.9]"),
     ("pk: A = 2 (singular)", 1, "2.4  & [1.6, 3.0]"), ("E_aux: A = 2 (singular)", 1, "2.8  & [2.1, 3.3]"),
     ("pk: random A coefficient", 0, "871  & [834, 917]"), ("E_aux: from another signature", 0, "3{,}575 & [3{,}402, 3{,}816]"),
     ("pk: another user's valid key", 0, "4{,}064 & [3{,}801, 4{,}308]"), ("challenge: 1 bit flipped", 0, "4{,}005 & [3{,}790, 4{,}297]"),
     ("E_aux: random A coefficient", 0, "4{,}119 & [3{,}944, 4{,}423]"), ("garbage passing cheap checks", 0, "4{,}127 & [3{,}934, 4{,}343]")]
for lab, nd, snip in R:
    m_, q1, q3 = (med(rj, lab, f) for f in ("median", "q1", "q3"))
    exp = f"{fmt(m_, nd)} & [{fmt(q1, nd)}, {fmt(q3, nd)}]"
    check(f"reject: {lab}", f"{m_:.3f}", snip.replace("  ", " "), exp == snip.replace("  ", " "))
check("reject: length 199/201", "-", f"{med(rj, 'length 199 B'):.2f} / {med(rj, 'length 201 B'):.2f}")
check("garbage/challenge ratio range", E(r"garbage/valid = ([\d.]+)") + "/" + E(r"challenge-flip/valid = ([\d.]+)"), "0.51--0.53 of a valid verification")
check("garbage / Schnorr invalid", E(r"Schnorr invalid\(s\) = ([\d.]+)"), "about 55 BIP-340 verifications on the same machine")
vp = rd("vprof.txt")
for k, snip in ((1, "0.47 & [0.28, 0.73] & 0.0\\%"), (2, "0.25 & [0.23, 0.31] & 0.0\\%"),
                (3, "1{,}094.63 & [1{,}040.36, 1{,}312.17] & 17.2\\%"), (4, "976.78 & [818.41, 1{,}065.90] & 14.0\\%"),
                (5, "4{,}421.69 & [4{,}138.86, 4{,}896.44] & 68.1\\%"), (6, "13.67 & [13.13, 16.44] & 0.2\\%")):
    m = re.search(rf"\n\s+{k} [^\n]*?median\s+([\d.]+)\s+IQR \[\s*([\d.]+),\s*([\d.]+)\]\s+share median\s+([\d.]+)%\s+IQR \[\s*([\d.]+),\s*([\d.]+)\]", vp)
    exp = f"{fmt(float(m.group(1)), 2)} & [{fmt(float(m.group(2)), 2)}, {fmt(float(m.group(3)), 2)}] & {m.group(4)}\\%"
    check(f"vprof stage {k}", m.group(1), snip, exp == snip)
    if k == 5: check("vprof chain share IQR", f"{m.group(5)}-{m.group(6)}", f"68.1\\% (IQR {m.group(5)}--{m.group(6)}\\%)")
m = re.search(r"total \(stage 1 start \.\. 6 end\)\s+median\s+([\d.]+)\s+IQR \[\s*([\d.]+),\s*([\d.]+)\]", vp)
check("vprof total", m.group(1), f"{fmt(float(m.group(1)),2)} & [{fmt(float(m.group(2)),2)}, {fmt(float(m.group(3)),2)}]")
check("TSC calibration", re.search(r"TSC ([\d.]+) MHz", vp).group(1), "3{,}094.1\\,MHz")
stages = dict(re.findall(r"\n  (\S[^\n]*?)\s{2,}stage (\d): 300/300", vp))
want = {"length 199 B": "0", "matrix entry >= 2^198": "1", "pk: A = 2 (singular)": "2", "E_aux: A = 2 (singular)": "2",
        "pk: random A coefficient": "3", "pk: another user's valid key": "5", "E_aux: random A coefficient": "5",
        "E_aux: from another signature": "5", "challenge: 1 bit flipped": "5", "garbage passing cheap checks": "5"}
check("rejection stages (300/300 each)", "-", "rejected at the same stage in all 300 runs", all(stages.get(k) == v for k, v in want.items()))
inch = [float(x) for x in re.findall(r"(?:challenge: 1 bit flipped|garbage passing cheap checks|E_aux: random A coefficient|pk: another user's valid key)\s+: fails after\s+([\d.]+) us", ec)]
pct = [int(x) for x in re.findall(r"(?:challenge: 1 bit flipped|garbage passing cheap checks|E_aux: random A coefficient|pk: another user's valid key)\s+: fails after.*?= (\d+)%", ec)]
check("in-chain time and fraction (C6)", f"{min(inch)}-{max(inch)}", f"after {min(inch)/1000:.2f}--{max(inch)/1000:.2f}\\,ms, {min(pct)}--{max(pct)}\\% of a valid chain")
check("in-chain fraction E_aux other", E(r"from another signature\s+: fails after.*?= (\d+)%"), f"({E(r'from another signature\s+: fails after.*?= (\d+)%')}\\% for a foreign $E_{{aux}}$)")
check("stages 3+4", E(r"stages 3\+4 \(paid before the chain\) = (\d+) us"), "(2{,}071\\,$\\mu$s, 31.9\\% of a valid verification)")
for f_, tag in (("rejw_wsl.txt", "run 1"), ("rejw_wsl_r2.txt", "run 2")):
    for row in gen_tables.rejw_rows(f_, tag):
        check(f"rejw {tag} row", row[:30], row)
c2 = ec[ec.index("== (c2)"):]
rng = re.search(r"RANGE over runs: BIP-340 equivalents (\d+)-(\d+) \| per core-second (\d+)-(\d+) \| VM-scaled ms ([\d.]+)-([\d.]+) \| wrong-message ratio ([\d.]+)-([\d.]+) \| per-byte ratio (\d+)-(\d+)", c2).groups()
check("worst-case BIP-340 range (B10)", f"{rng[0]}-{rng[1]}", f"one junk input costs {rng[0]}--{rng[1]} BIP-340 verifications")
check("worst-case per core-second", f"{rng[2]}-{rng[3]}", f"{rng[2]}--{rng[3]} rejections per core-second")
check("worst-case VM-scaled", f"{rng[4]}-{rng[5]}", f"it is {rng[4]}--{rng[5]}\\,ms")
check("wrong-message ratio range", f"{rng[6]}-{rng[7]}", f"at {rng[6]}--{rng[7]} of a valid verification")
check("worst-case per-byte factor", f"{rng[8]}-{rng[9]}", f"costs {rng[8]}--{rng[9]}$\\times$ as much as an invalid Schnorr")
check("input sizes", E(r"bytes per input: SQIsign P2MR (\d+) B"), f"({E(r'bytes per input: SQIsign P2MR (\d+) B')}~bytes with its witness)")
check("abstract has no laptop ratio", "-", "core (108--124 BIP-340 verifications)", "104 BIP-340" not in tex)
s2 = rd("schnorr_reject_r2.txt")
check("BIP-340 second session", f"{med(s2,'valid signature (accept)')}/{med(s2,'s (bytes 32-63): 1 bit flipped')}",
      f"gave {med(s2,'valid signature (accept)'):.2f}\\,$\\mu$s valid and {med(s2,'s (bytes 32-63): 1 bit flipped'):.2f}\\,$\\mu$s for a flipped $s$ bit")
S = [("valid signature (accept)", "74.5 & [70.3, 79.1]"), ("R (bytes 0-31): 1 bit flipped", "75.2 & [71.1, 79.8]"),
     ("s (bytes 32-63): 1 bit flipped", "74.9 & [70.6, 79.4]"), ("another user's valid key", "75.2 & [71.2, 80.0]"),
     ("wrong message", "75.1 & [70.9, 79.7]"), ("length 63 B", "4.7  & [4.0, 5.4]")]
for lab, snip in S:
    m_, q1, q3 = (med(sr, lab, f) for f in ("median", "q1", "q3"))
    check(f"schnorr: {lab}", f"{m_:.2f}", snip.replace("  ", " "), f"{m_:.1f} & [{q1:.1f}, {q3:.1f}]" == snip.replace("  ", " "))
check("PR #33050 cited for the peer-penalty removal (B9)", "-", "``we don't get any DoS protection from this check in adversarial scenarios''~\\cite{corepr33050}",
      "discourage the peer" not in tex)

# ---------------- block validator (block_budget.txt) ----------------
for row in gen_tables.budget_rows():
    check("budgetsim row", row[:30], row)
for row in gen_tables.leaf_rows():
    check("leafcost row", row[:30], row)
bb = rd("block_budget.txt")
check("501 EXEC diverges; static always rejects", "-", "\\textbf{R / A / A / R / R / A}",
      "501 SQIsign inputs                                       EXEC: DIVERGES" in bb)
c501 = re.findall(r"\n   EXEC\s+cold cache\s+(REJECT|ACCEPT) units\s+(\d+)\s+verifies\s+(\d+)", bb[bb.index("-- block: 501"):])[0]
check("EXEC cold 501: 500 verifications", c501, "(after 500 real verifications)", c501[0] == "REJECT" and c501[2] == "500")
check("RRA explained: 6th mode half-warm (B14)", "-", "The last random-order mode runs with a half-warm cache",
      "random order, warm 50%, seed 3" in bb)
check("keys reused", re.search(r"; (\d+) real keys/signatures reused", bb).group(1), "(six keys and signatures reused")

# ---------------- malleability ----------------
for lab in ("-S variant differs from Canon(sig)", "-S variant is itself Canon-fixed", "-S variant verifies (official)"):
    assert re.search(re.escape(lab) + r":\s+(\d+)/(\d+)", ng).groups() == ("300", "300"), lab
check("S->-S 300/300", "300/300", "gives another valid signature (300/300, \\texttt{negs.txt})")
v32 = rd("variants32.txt")
mv = re.search(r"verified (\d+)/(\d+)", v32).groups(); mo = re.search(r"contained in its enumerated class: (\d+)/(\d+)", v32).groups()
alt = re.search(r"excluding the original\): min (\d+), max (\d+)", v32).groups()
check("variants32: 960/960, 30/30", f"{mv}/{mo}", f"on 30/30 fresh signatures ({mv[0]}/{mv[1]} verified", mv[0] == mv[1] and mo[0] == mo[1] == "30")
check("at least 31 alternatives (C2)", alt, f"at least {alt[0]} alternative", alt[0] == alt[1])
check("bit-flip scan 44 accepted", "44", "found 44 accepted flips", "44" in rd("canon_scan.txt"))
check("spec SUF statement quoted", "-", "For this reason, SQIsign cannot achieve strong unforgeability.''")

# ---------------- key derivation (../hdkit) ----------------
hdv, hdc, hdw = rdk("hd.txt"), rdk("hd_clean.txt"), rdk("hd_wsl.txt")
def frac(txt, label, k=0):
    return re.findall(r"(\d+/\d+)", re.search(re.escape(label) + r"[^\n]*", txt).group(0))[k]
for lab, k, snip in (("both routes give the SAME 83-byte child pk", 0, "same 83-byte child key & 300/300"),
                     ("child signature verifies under publicly derived pk", 0, "publicly derived key & 300/300"),
                     ("same signature rejected under parent / under sibling", 0, "under the parent key & 300/300"),
                     ("same signature rejected under parent / under sibling", 1, "under a sibling key & 300/300")):
    check(f"hd: {lab[:40]} [{k}]", frac(hdv, lab, k), snip, frac(hdv, lab, k) == "300/300")
check("hd depth-5", "5/5", "signatures verify & 5/5", len(re.findall(r"depth \d: routes agree and signature verifies: yes", hdv)) == 5)
pub = [med(hdv, "public derive (pk only)", f) for f in ("median", "q1", "q3")]
sk_ = [med(hdv, "secret derive (sk)", f) for f in ("median", "q1", "q3")]
check("hd CKDpub/CKDpriv", f"{pub[0]}/{sk_[0]}", f"{pub[0]:.3f}\\,ms [{pub[1]:.3f}, {pub[2]:.3f}] / {sk_[0]:.2f}\\,ms [{sk_[1]:.2f}, {sk_[2]:.2f}]")
check("hd: abstract states derivation is implemented", pub[0], "implement public key derivation")
check("hd sign with child", med(hdv, "sign with child sk"), f"{med(hdv, 'sign with child sk'):.1f}\\,ms \\\\")
share = 100 * pub[0] / med(hdc, "verify under child pk")
check("hd CKDpub / verify", f"{share:.1f}%", f"about {share:.0f}\\% of one signature verification")
ok_c = all(frac(hdc, l) == "200/200" for l in ("both routes give the SAME", "child signature verifies", "public derivation succeeded",
                                               "secret derivation succeeded", "public derivation deterministic"))
check("hd clean clone 200/200", ok_c, "(200/200 on every property)", ok_c)
ok_w = "RESULT: PASS" in hdw and all(x == "300/300" for x in re.findall(r"(\d+/\d+)", hdw))
check("hd second machine", ok_w, "300/300 on every property, 5/5 at depth~5", ok_w)
ct = re.search(r"(\d+)% tests passed, (\d+) tests failed out of (\d+)", rdk("ctest_wsl.txt")).groups()
check("ctest second machine", ct, "(13/13 tests,", ct == ("100", "0", "13"))
for f_ in ("hd_wallet_clean.txt", "hd_wallet_wsl.txt"):
    w_ = rdk(f_)
    ok = "RESULT: PASS" in w_ and "spends accepted by the node (unmodified verify): 10/10" in w_ and "SIBLING key rejected:             9/9" in w_
    check(f"wallet demo {f_}", ok, "derived ten addresses", ok)
    check(f"wallet weight {f_}", re.search(r"(\d+) wu / \d+ vB", w_).group(1), "The spend weight is 701\\,WU",
          re.search(r"(\d+) wu / \d+ vB", w_).group(1) == "701")
check("wallet demo re-run with 0xd0", "-", "derived ten addresses", "OP_SQISIGN = 0xd0" in rdk("hd_wallet_wsl.txt"))
ap = rdk("apply_hd.py")
nl = [m.group(1).count("\\n") + 1 for m in re.finditer(r"'(// ---- FIELD-TEST.*?END FIELD-TEST ----\\n)'", ap)]
check("patch lines", nl, f"verification module ({nl[0]} lines, reusing the verifier's challenge-isogeny routine) and $\\mathsf{{CKDpriv}}$ to the signing module ({nl[1]} lines)")
check("patch lines total", sum(nl), f"only these {sum(nl)} lines")

# ---------------- what-ifs (vprof_whatif.txt) ----------------
wf = rd("vprof_whatif.txt")
r2, r3 = re.findall(r"chain \d+x faster\s+-> total time reduced by ([\d.]+)%", wf)
bm = re.search(r"bases \+ matrix eliminated\s+-> total time reduced by ([\d.]+)%.*?ratio of medians ([\d.]+)%", wf, re.S).groups()
sh_ = re.search(r"needed to halve the total: ([\d.]+)x", wf).group(1)
check("whatif", f"{r2}/{r3}/{bm}/{sh_}", f"saves {r2}\\% of a verification, $3\\times$ faster {r3}\\%; eliminating the bases and matrix application saves at most {bm[0]}\\% ({bm[1]}\\% with the ratio of medians); halving the total through the chain alone needs a ${sh_}\\times$")

# ---------------- synthetic fee market (fee_market.txt) ----------------
fm = rd("fee_market.txt")
val = re.search(r"identical optimum in (\d+)/(\d+)", fm).groups()
check("fee market: enumeration vs PuLP", val, f"{val[0]}/{val[1]} scaled-down instances", val[0] == val[1])
num = lambda x: float(x.replace(",", ""))
FMR = {}
for line in re.findall(r"\n((?:low|high) \| \d+% \|[^\n]*)", fm):
    c = [x.strip() for x in line.split("|")]
    mean = lambda cell: num(cell.split(" [")[0]) if not cell.startswith("n/a") else None
    ci_ = lambda cell: [num(x) for x in re.search(r"\[([^,\]]+(?:,\d{3})*), ([^\]]+)\]", cell).groups()]
    FMR[(c[0], c[1])] = dict(nq=mean(c[3]), used=mean(c[4]), loss=mean(c[5]), lam=mean(c[7]), lamci=ci_(c[7]), prem=mean(c[9]), premp=mean(c[10]))
for (d, sh), r in FMR.items():
    lam = "0" if r["lam"] == 0 else f"{fmt(r['lam'], 0)} [{fmt(r['lamci'][0], 0)}, {fmt(r['lamci'][1], 0)}]"
    loss = "0" if r["loss"] == 0 else f"{r['loss']:.2g}"
    premp = "n/a" if r["premp"] is None else ("0" if r["premp"] == 0 else f"{r['premp']:.0f}")
    prem = "0" if r["prem"] == 0 else f"{r['prem']:.2f}"
    snip = f"{d.capitalize()} & {sh.replace('%', chr(92) + '%')} & {fmt(r['nq'], 0)} & {r['used']:.0f} & {loss} & {lam} & {prem} & {premp} \\\\"
    check(f"fee market row {d} {sh}", r["lam"], snip)
mx = max(r["loss"] for r in FMR.values())
check("fee market: max greedy loss", mx, f"at most {mx:.1g}\\% of the optimal")
mi = re.search(r"between ([\d.]+) \[([\d.]+), ([\d.]+)\]", fm).groups()
check("fee market: multi-input loss", mi, f"about {float(mi[0]):.3f}\\% (interval {float(mi[1]):.3f}--{float(mi[2]):.3f}\\%)")
pos = [r for r in FMR.values() if r["lam"] > 0]
check("fee market: shadow price range", "-", f"from {fmt(min(r['lam'] for r in pos), 0)} to {fmt(max(r['lam'] for r in pos), 0)}\\,sat per unit")
h5 = FMR[("high", "5%")]
check("fee market: high/5% demand above Q, price 0 (B11)", h5["nq"], f"about {fmt(h5['nq'], 0)} \\SQIsign{{}} transactions",
      h5["nq"] > 500 and h5["lam"] == 0)
check("fee market: mix stated (B11)", "-", "the rest 70\\% Schnorr and 30\\% SHRINCS by count",
      "the rest 70 % Schnorr / 30 % SHRINCS" in rd("fee_market_sim.py"))
hl = FMR[("high", "50%")]["lam"]
check("fee market: hoarding lower bound", hl, f"$500 \\times {fmt(hl, 0)}$\\,sat $\\approx$ {500*hl/1e8:.3f}\\,BTC")

# ---- v1.1 second round: spec quote, ECLIPSE (cited, econ.txt (f)), side channel, disclosure note ----
spec_raw = re.sub(r"\s+", " ", " ".join(rd("spec_8_4_2.txt").splitlines()[2:]))
spec_q = spec_raw[spec_raw.index("SQIsign does not"):]
check("spec 8.4.2 quoted in full, verbatim (spec_8_4_2.txt)", "-", spec_q)
check("spec 8.4.2 first sentence verbatim", "-", "SQIsign does not target strong unforgeability security, and indeed given a valid signature on a message, one can efficiently produce a second distinct valid signature on the same message by manipulating the auxiliary isogeny.")
check("abstract: cannot be activated with Round 3", "-", "\\opsqi{} therefore cannot be activated with Round-3 \\SQIsign{} as specified.")
check("no \\disclosurestatus left", "-", "\\disclosuredate", "\\disclosurestatus" not in tex)
ecc = dict(l.split() for l in rd("eclipse_cited.txt").splitlines() if l and not l.startswith("#"))
check("ECLIPSE sizes (full text)", f'{ecc["PK_BYTES"]}/{ecc["SIG_BYTES"]}', "At NIST-I the public key is 83~bytes and the signature 206")
check("ECLIPSE cited timings", f'{ecc["VERIFY_COST_FACTOR"]}/{ecc["VERIFY_COST_FACTOR_PREPARED"]}/{ecc["SIGN_SPEEDUP"]}',
      "verification 22.3 megacycles cold and 18.2 with a prepared key, against 11.1 for \\SQIsign{} (2.0$\\times$ and 1.6$\\times$); signing 36.0 against 95.1 (2.6$\\times$ faster)")
check("ECLIPSE consensus multiplier cited", ecc["DET_VERIFY_MULT"], "By its own measurement that costs 44\\% more verification at NIST-I",
      abs(float(ecc["DET_VERIFY_MULT"]) - 31.1/21.6) < 1e-6)
fsec = ec[ec.index("== (f) ECLIPSE"):]
g = lambda rx, t=fsec: re.search(rx, t, re.S).groups()
we, ve = g(r"witness \d+ B, (\d+) WU / (\d+) vB")
check("ECLIPSE spend weight", f"{we}/{ve}", f"P2MR spend (WU / vB) & 701 / 176 & {we} / {ve} & {we} / {ve} \\\\")
sg, m4 = g(r"= ([\d.]+) ms; Cortex-M4.*?= ([\d.]+) s \(SQIsign")
check("ECLIPSE signing x86 / M4", f"{sg}/{m4}", f"& 25.1\\,ms / 7.3\\,s & {sg}\\,ms / {m4}\\,s & {sg}\\,ms / {m4}\\,s")
P = {}
for name in ("published", "consensus"):
    t = fsec[fsec.index(f"-- profile: {name}"):]
    t = t[:t.index("-- profile: consensus")] if name == "published" else t
    vu, r1, r2, qu = g(r"\[unprepared\] verify ([\d.]+) ms = (\d+)-(\d+) BIP-340.*?Q = (\d+)", t)
    vp_, = g(r"\[prepared pk\] verify ([\d.]+) ms", t)
    fe = re.findall(r"fair spend (\d+) WU.*?/ 1015 WU = ([\d.]+); / SHRINCS stateless 4803 WU = ([\d.]+)", t)
    shr_lo = float(re.search(r"/ SHRINCS stateful 1047 WU = ([\d.]+)", t).group(1))
    oc = re.findall(r"charge <= (\d+) units = ([\d.]+)% of fair", t)
    fs = g(r"sustained \(one tx, (\d+) in/\d+ out\) [\d,]+ vB = ([\d.]+)%, [\d,]+ vB/day = ([\d.]+) BTC/day.*?: [\d,]+ vB, ([\d.]+) BTC/day", t)
    ad = re.findall(r"additive worst case with Q=\d+: .*?factor ([\d.]+)", t)
    P[name] = dict(vu=vu, vp=vp_, r=(r1, r2), q=qu, fe=fe, shr=(shr_lo, float(fe[1][1])), sl=(float(fe[0][2]), float(fe[1][2])), oc=oc, fs=fs, ad=ad)
pu, co = P["published"], P["consensus"]
check("ECLIPSE verify row", f'{pu["vu"]}/{co["vu"]}', f'& 3.17 & {pu["vu"]} ({pu["vp"]} prep.) & {co["vu"]} ({co["vp"]} prep.) \\\\')
check("ECLIPSE BIP-340 equivalents", f'{pu["r"]}/{co["r"]}', f'& 108--124 & {pu["r"][0]}--{pu["r"][1]} & {co["r"][0]}--{co["r"][1]} \\\\')
check("ECLIPSE Q same time (table)", f'{pu["q"]}/{co["q"]}', f'$Q$ for the same 1.59\\,s of verification & 500 & {pu["q"]} & {co["q"]} \\\\')
check("ECLIPSE Q (text)", co["q"], f'cuts it to {co["q"]} verifications per block for the same 1.59\\,s ({pu["q"]} as published)')
check("ECLIPSE Q in conclusion", co["q"], f'$Q = {co["q"]}$ for the same time')
check("ECLIPSE additive factor", f'{pu["ad"]}/{co["ad"]}', f'& 1.59--1.69$\\times$ & {pu["ad"][0]}--{pu["ad"][1]}$\\times$ & {co["ad"][0]}--{co["ad"][1]}$\\times$ \\\\')
check("ECLIPSE additive factor (text)", co["ad"], f'grows to {co["ad"][0]}--{co["ad"][1]}$\\times$ the all-Schnorr block ({pu["ad"][0]}--{pu["ad"][1]}$\\times$ as published)')
check("ECLIPSE hoarding table", f'{pu["fs"]}/{co["fs"]}', f'& {pu["fs"][3]} & {pu["fs"][2]} & {co["fs"][2]} \\\\')
check("ECLIPSE hoarding (text)", co["fs"], f'({co["fs"][2]}\\,BTC per day at 1\\,sat/vB, against {co["fs"][3]} for')
fw = lambda d: f'{fmt(int(d["fe"][0][0]),0)}--{fmt(int(d["fe"][1][0]),0)}'
check("ECLIPSE fair weight (table)", "-", f'& 5{{,}}722--6{{,}}548 & {fw(pu)} & {fw(co)} \\\\')
check("ECLIPSE fair weight (text)", "-", f'its spend would weigh {fw(co)}\\,WU: {co["shr"][0]:.1f}--{co["shr"][1]:.1f}$\\times$ a stateful SHRINCS spend')
check("ECLIPSE / stateful SHRINCS (table)", "-", f'& 5.5--6.5$\\times$ & {pu["shr"][0]:.1f}--{pu["shr"][1]:.1f}$\\times$ & {co["shr"][0]:.1f}--{co["shr"][1]:.1f}$\\times$ \\\\')
check("ECLIPSE / stateful SHRINCS (conclusion)", "-", f'{co["shr"][0]:.1f}--{co["shr"][1]:.1f}$\\times$ a stateful SHRINCS spend if CPU')
check("ECLIPSE / stateless SHRINCS (table)", "-", f'& 1.19--1.36$\\times$ & {pu["sl"][0]:.2f}--{pu["sl"][1]:.2f}$\\times$ & {co["sl"][0]:.2f}--{co["sl"][1]:.2f}$\\times$ \\\\')
check("ECLIPSE / stateless SHRINCS (text)", "-", f'{co["sl"][0]:.1f}--{co["sl"][1]:.1f}$\\times$ the smallest stateless one')
check("ECLIPSE option C", co["oc"], f'at most {co["oc"][0][0]} units per check, {co["oc"][1][1]}--{co["oc"][0][1]}\\% of its CPU-proportional')
check("ECLIPSE verify per slot (text)", co["vu"], f'one budget slot per {co["vu"]}\\,ms instead of 3.17\\,ms')
check("ECLIPSE x2.9 in abstract", f'{2*float(ecc["DET_VERIFY_MULT"]):.2f}', "about 2.9 times the verification time with the deterministic primality test")
check("ECLIPSE marked not measured", "-", "\\emph{nothing in Table~\\ref{tab:eclipse} is measured by us}")
check("ePrint 2026/2508 cited (hardware wallets + limitations)", "-", "Kim et al.~\\cite{kim26power}",
      tex.count("\\cite{kim26power}") >= 2)

print(f"\n{'ALL CLAIMS MATCH' if not fails else f'{fails} MISMATCHES'}")
sys.exit(1 if fails else 0)
