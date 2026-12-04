#!/usr/bin/env python3
"""
SQIsign-BTC: a SYNTHETIC two-resource fee market (block weight + OP_SQISIGN budget). Not a prediction.

Mempool: 1-in/1-out transactions of three kinds, weights from this kit's serializer
  Schnorr P2TR key path (btc_results.json), stateful SHRINCS P2MR with a 548-B signature (econ.txt; CPU not
  charged, budget 0; P2MR depth 1), SQIsign P2MR depth 1 = SQIsign leaf + backup leaf (btc_results.json; budget 1).
Depth-0 (single-leaf) P2MR outputs are anyone-can-spend under BIP-360 v0.12.1 and are not used.
Fee rates ~ lognormal (sat/vB), clipped at 1 sat/vB; fee = rate x vsize. Demand scenarios: mempool weight 1.25x
(low) or 3x (high) the block, median rate 2 or 10 sat/vB, sigma 1.0. SQIsign share of transactions by count: 5,
20, 50 %; the rest 70 % Schnorr / 30 % SHRINCS. Block: 4,000,000 WU and Q = 500.

Selectors
  (i)  greedy by sat/vB, skipping whatever does not fit (weight or budget);
  (ii) revenue-optimal under both constraints. With one weight per kind the optimum takes the top-n fees of each
       kind, so it is found EXACTLY by enumerating (n_SQIsign, n_SHRINCS) and filling with Schnorr. This
       enumeration is checked against a PuLP integer program (HiGHS, gap 0) on scaled-down instances.
Shadow price of the budget: dual of the budget constraint in the LP relaxation (PuLP + CBC), in sat per unit.
Extra fee of a SQIsign user = that shadow price: on top of the weight-clearing price (weight dual x 701 WU), an
included SQIsign spend must pay lambda sat. Cross-checked against the lowest included fee rates in the optimum.
Sensitivity (extra): SQIsign transactions with 1-5 inputs (budget use = inputs), where the optimum is a PuLP
integer program (time-limited; bracketed by the LP bound).

Fixed seed, 20 repetitions per scenario; mean and 95 % t-interval.
Usage: .venv/bin/python fee_market_sim.py > fee_market.txt
"""
import json, math, os, random, re, statistics, sys, time
import pulp
from btc_witness import cs

H = os.path.dirname(os.path.abspath(__file__))
btc = json.load(open(os.path.join(H, "btc_results.json")))
ec = open(os.path.join(H, "econ.txt")).read()
W_SCH = btc["Schnorr P2TR key-path (baseline)"]["wu"]
W_SQI = btc["<pk> OP_SQISIGN, P2MR +1 backup leaf"]["wu"]           # depth 1 (depth 0 is anyone-can-spend)
W_SHR = int(re.search(r"stateful 548 B minimum.*?(\d+) WU", ec).group(1))
WIT_SQI_IN = btc["<pk> OP_SQISIGN, P2MR +1 backup leaf"]["wit"] - 2          # per-input witness bytes
MWU, Q, REPS, SEED = 4_000_000, 500, 20, 20261127
T95 = 2.093                                                              # t_{19, 0.975}
vsize = lambda w: -(-w // 4)

def w_sqi_multi(k):                                                      # one tx, k SQIsign P2MR inputs, 1 output
    base = 4 + len(cs(k)) + 41 * k + 1 + 43 + 4
    return 4 * base + 2 + k * WIT_SQI_IN

def mempool(rng, demand, frac, multi=False):
    mult, med = {"low": (1.25, 2.0), "high": (3.0, 10.0)}[demand]
    ew = frac * (w_sqi_multi(3) if multi else W_SQI) + (1 - frac) * (0.7 * W_SCH + 0.3 * W_SHR)
    txs = []                                                             # (kind, weight, budget units, fee)
    for _ in range(round(mult * MWU / ew)):
        u = rng.random()
        if u < frac:
            k = rng.randint(1, 5) if multi else 1
            kind, w, q = "sqi", (w_sqi_multi(k) if multi else W_SQI), k
        elif u < frac + (1 - frac) * 0.7: kind, w, q = "sch", W_SCH, 0
        else: kind, w, q = "shr", W_SHR, 0
        rate = max(1.0, rng.lognormvariate(math.log(med), 1.0))
        txs.append((kind, w, q, int(rate * vsize(w))))
    return txs

def greedy(txs, W=MWU, QQ=Q):
    R = w_used = q_used = 0
    for kind, w, q, f in sorted(txs, key=lambda t: -t[3] / vsize(t[1])):
        if w_used + w <= W and q_used + q <= QQ: w_used += w; q_used += q; R += f
    return R, w_used, q_used

def exact_homog(txs, W=MWU, QQ=Q):
    """Exact optimum when every kind has a single weight (top-n per kind; enumerate n_sqi, n_shr)."""
    by = {k: sorted((t[3] for t in txs if t[0] == k), reverse=True) for k in ("sch", "shr", "sqi")}
    pre = {k: [0] for k in by}
    for k, v in by.items():
        for f in v: pre[k].append(pre[k][-1] + f)
    best = (-1, 0, 0, 0)
    for n_q in range(min(QQ, len(by["sqi"])) + 1):
        rem_q = W - n_q * W_SQI
        if rem_q < 0: break
        Pq = pre["sqi"][n_q]
        for n_s in range(min(len(by["shr"]), rem_q // W_SHR) + 1):
            n_a = min(len(by["sch"]), (rem_q - n_s * W_SHR) // W_SCH)
            R = Pq + pre["shr"][n_s] + pre["sch"][n_a]
            if R > best[0]: best = (R, n_a, n_s, n_q)
    R, n_a, n_s, n_q = best
    lowest = {k: (by[k][n - 1] / vsize({"sch": W_SCH, "shr": W_SHR, "sqi": W_SQI}[k]) if n else None)
              for k, n in (("sch", n_a), ("shr", n_s), ("sqi", n_q))}
    return R, n_q, lowest

def lp_duals(txs, W=MWU, QQ=Q):
    P = pulp.LpProblem("lp", pulp.LpMaximize)
    x = [pulp.LpVariable(f"x{i}", 0, 1) for i in range(len(txs))]
    P += pulp.lpDot([t[3] for t in txs], x)
    P += (pulp.lpDot([t[1] for t in txs], x) <= W, "W")
    P += (pulp.lpDot([t[2] for t in txs], x) <= QQ, "Q")
    P.solve(pulp.PULP_CBC_CMD(msg=False))
    assert pulp.LpStatus[P.status] == "Optimal"
    return pulp.value(P.objective), P.constraints["W"].pi, P.constraints["Q"].pi

def milp(txs, W=MWU, QQ=Q, gap=0.0, tl=None):
    P = pulp.LpProblem("ip", pulp.LpMaximize)
    x = [pulp.LpVariable(f"x{i}", cat="Binary") for i in range(len(txs))]
    P += pulp.lpDot([t[3] for t in txs], x)
    P += pulp.lpDot([t[1] for t in txs], x) <= W
    P += pulp.lpDot([t[2] for t in txs], x) <= QQ
    P.solve(pulp.HiGHS(msg=False, gapRel=gap, timeLimit=tl))
    return round(pulp.value(P.objective))

def ci(v):
    if not v: return "n/a (weight not binding)"
    m = statistics.mean(v); h = T95 * statistics.stdev(v) / math.sqrt(len(v)) if len(v) > 1 else 0
    return f"{m:,.4g} [{m-h:,.4g}, {m+h:,.4g}]"

def main():
    print("SYNTHETIC two-resource fee market (fee_market_sim.py). Model, not a prediction.")
    print(f"weights: Schnorr {W_SCH} WU, SHRINCS stateful (548 B) {W_SHR} WU, SQIsign P2MR depth 1 {W_SQI} WU "
          f"({vsize(W_SQI)} vB); block {MWU:,} WU, Q = {Q}; seed {SEED}, {REPS} reps; mean [95% t-interval]")
    print(f"PuLP {pulp.__version__}; LP duals via CBC; integer programs via HiGHS")
    print("mix: SQIsign share by COUNT of txs; the rest 70% Schnorr / 30% SHRINCS by count\n")

    # ---- 1. validation of the exact enumeration against a PuLP integer program (gap 0), scaled-down blocks ----
    rng = random.Random(SEED - 1); agree = 0; nval = 20
    for r in range(nval):
        txs = mempool(rng, rng.choice(("low", "high")), rng.choice((0.05, 0.2, 0.5)))[:400]
        Ws, Qs = 100_000, 12
        e = exact_homog(txs, Ws, Qs)[0]; m = milp(txs, Ws, Qs, gap=0.0)
        agree += e == m
    print(f"== 1. exact enumeration vs PuLP integer program (gap 0) on {nval} instances of 400 txs, "
          f"100,000 WU, Q = 12: identical optimum in {agree}/{nval} ==\n")

    # ---- 2. main scenarios ----
    print("== 2. results per scenario (mean [95% CI] over 20 reps) ==")
    hdr = ("demand", "SQIsign share", "txs", "SQIsign txs", "budget used (opt)", "greedy loss % of opt",
           "greedy loss (sat)", "shadow price (sat/unit)", "weight price (sat/vB)", f"premium (sat/vB on {vsize(W_SQI)} vB)",
           "premium % of weight fee", "min incl. rate SQIsign / other (sat/vB)")
    print(" | ".join(hdr))
    rows = []
    for demand in ("low", "high"):
        for frac in (0.05, 0.2, 0.5):
            acc = {k: [] for k in ("n", "nq", "used", "loss", "losss", "lam", "mu", "prem", "premp", "rq", "ro")}
            for rep in range(REPS):
                rng = random.Random(f"{SEED}-{demand}-{frac}-{rep}")
                txs = mempool(rng, demand, frac)
                Rg, _, _ = greedy(txs)
                Ro, n_q, low = exact_homog(txs)
                lpv, mu, lam = lp_duals(txs)
                assert Ro >= Rg and lpv >= Ro - 1
                acc["n"].append(len(txs)); acc["nq"].append(sum(t[0] == "sqi" for t in txs)); acc["used"].append(n_q)
                acc["loss"].append(100 * (Ro - Rg) / Ro); acc["losss"].append(Ro - Rg)
                acc["lam"].append(lam); acc["mu"].append(4 * mu); acc["prem"].append(lam / vsize(W_SQI))
                if mu > 1e-9: acc["premp"].append(100 * lam / (mu * W_SQI))
                others = [x for x in (low["sch"], low["shr"]) if x is not None]
                acc["rq"].append(low["sqi"] or 0.0); acc["ro"].append(min(others) if others else 0.0)
            print(f"{demand} | {int(100*frac)}% | {ci(acc['n'])} | {ci(acc['nq'])} | {ci(acc['used'])} | {ci(acc['loss'])} | "
                  f"{ci(acc['losss'])} | {ci(acc['lam'])} | {ci(acc['mu'])} | {ci(acc['prem'])} | {ci(acc['premp'])}{'' if len(acc['premp']) in (0, REPS) else f' ({len(acc["premp"])} reps with binding weight)'} | "
                  f"{ci(acc['rq'])} / {ci(acc['ro'])}")
            rows.append((demand, frac, acc))
    print("\n  shadow price = LP dual of the budget constraint; weight price = 4 x LP dual of the weight constraint;")
    print(f"  premium = shadow price spread over the spend's {vsize(W_SQI)} vB; 'min incl. rate' = lowest fee rate included by the")
    print(f"  exact optimum for SQIsign and for the other kinds (their gap x {vsize(W_SQI)} vB approximates the shadow price).")

    # ---- 3. sensitivity: SQIsign transactions with 1-5 inputs (budget use = inputs) ----
    print("\n== 3. sensitivity (extra): SQIsign txs with 1-5 inputs, high demand, 20% SQIsign; optimum = PuLP integer "
          "program (HiGHS, gap 1e-6, 60 s limit), bracketed by the LP bound ==")
    lo, hi, lams = [], [], []
    for rep in range(REPS):
        rng = random.Random(f"{SEED}-multi-{rep}")
        txs = mempool(rng, "high", 0.2, multi=True)
        Rg, _, _ = greedy(txs)
        lpv, mu, lam = lp_duals(txs)
        Rm = milp(txs, gap=1e-6, tl=60)
        lo.append(100 * (Rm - Rg) / Rm); hi.append(100 * (lpv - Rg) / lpv); lams.append(lam)
    print(f"  greedy loss % of optimum: between {ci(lo)} (vs best integer solution) and {ci(hi)} (vs LP bound)")
    print(f"  shadow price {ci(lams)} sat/unit")

if __name__ == "__main__":
    t0 = time.time(); main(); print(f"\n(run time {time.time()-t0:.0f} s)", file=sys.stderr)
