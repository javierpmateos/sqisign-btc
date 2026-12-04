#!/usr/bin/env python3
"""Exact simulation of the scalar logic of ec_biscalar_mul_verif (SQIsign Round 3, ec.c) on real signatures,
to measure how much its control flow varies between signatures and what lockstep (8 lanes) would cost.
Matrix entries: 4 x 25-byte little-endian at signature offsets 82,107,132,157 = m00, m01, m10, m11.
Calls per verification: R = [m00]P + [m10]Q and S = [m01]P + [m11]Q, kbits = 198."""
import random, statistics

KBITS = 198
# F_p^2 op costs measured on this machine (TSC cycles): fp2_mul 144.4, fp2_sqr 87.6, add/sub ~2 x 8.2
M, S, A = 144.4, 87.6, 16.4
XADD = 4 * M + 2 * S + 6 * A          # x-only differential addition
XDBL = 3 * M + 2 * S + 4 * A          # x-only doubling with A24
XDBLADD = XADD + XDBL                 # one Montgomery-ladder step (upper bound)

def ents(sig): return [int.from_bytes(sig[82 + 25 * j: 107 + 25 * j], "little") for j in range(4)]

def biscalar(s0, s1):
    """returns (n_add_only, n_add_dbl, n_final_dbl, needs_mul, loop_checks)"""
    s0 &= (1 << KBITS) - 1; s1 &= (1 << KBITS) - 1
    a = ad = 0; checks = 0
    while True:
        checks += 1
        if s0 == 0: break
        if s1 < s0: s0, s1 = s1, s0
        if s1 < 4 * s0:
            s1 -= s0; a += 1
        elif (s1 & 1) == (s0 & 1):
            s1 = (s1 - s0) >> 1; ad += 1
        elif not (s1 & 1):
            s1 >>= 1; ad += 1
        else:
            s0 >>= 1; ad += 1
    fd = 0
    while not (s1 & 1): s1 >>= 1; fd += 1
    return a, ad, fd, s1 != 1, checks

def verify_ops(sig):
    m00, m01, m10, m11 = ents(sig)
    r = [biscalar(m00, m10), biscalar(m01, m11)]
    return r

def cost(ops):          # scalar cycles for one call
    a, ad, fd, mul, _ = ops
    return a * XADD + ad * (XADD + XDBL) + fd * XDBL + (KBITS * XDBLADD if mul else 0)

sigs = [bytes.fromhex(l.split()[1]) for l in open("dataset.txt")]
per = [verify_ops(s) for s in sigs]

# --- validation against coverage counts (run D: 200 distinct sigs; run S: sig #0 x 200) ---
loop_true = sum(o[0] + o[1] for v in per for o in v)            # iterations = times "while(!is_zero(s0))" continued
muls = sum(o[3] for v in per for o in v)
s0_iters = sum(o[0] + o[1] for o in per[0]) * 200
print(f"simulated loop iterations, 200 distinct sigs: {loop_true}   (coverage, ec.c:707 b0: 114967)")
print(f"simulated loop iterations, sig#0 x200:       {s0_iters}   (coverage: 113800)")
print(f"signatures needing the final ec_mul:          {sum(any(o[3] for o in v) for v in per)}   (coverage: 73)")

# --- per-signature variation and costs ---
iters = [sum(o[0] + o[1] for o in v) for v in per]
cyc = [sum(cost(o) for o in v) for v in per]
print(f"\nper verification: iterations mean {statistics.mean(iters):.1f}, min {min(iters)}, max {max(iters)}, sd {statistics.pstdev(iters):.1f}")
print(f"scalar biscalar cost per verification: mean {statistics.mean(cyc)/1e6:.3f} Mcyc = {statistics.mean(cyc)/8.57e6*100:.1f}% of verify (8.57 Mcyc)")

# --- lockstep models over random batches of 8 ---
rng = random.Random(1)
def lockstep_same_algo(batch):
    # every iteration does xADD and xDBL (masked); iterations = max over lanes, per call; final dbl = max; mul if any
    tot = 0
    for c in range(2):
        ops = [per[i][c] for i in batch]
        tot += max(o[0] + o[1] for o in ops) * (XADD + XDBL) + max(o[2] for o in ops) * XDBL + (KBITS * XDBLADD if any(o[3] for o in ops) else 0)
    return tot          # cost in "lane-parallel" units: the batch pays this once for 8 lanes
def lockstep_uniform_ladder():
    # replacement: fixed 3-point ladder computing [a]P+[b]Q via P+[k]Q then [a]: per call 198*(XDBL+2*XADD) + 198*XDBLADD
    return 2 * (KBITS * (XDBL + 2 * XADD) + KBITS * XDBLADD)
res = {"same": [], "unif": []}
for _ in range(20000):
    b = rng.sample(range(len(per)), 8)
    actual = sum(cyc[i] for i in b)
    res["same"].append(8 * lockstep_same_algo(b) / actual)
    res["unif"].append(8 * lockstep_uniform_ladder() / actual)
for k, name in (("same", "same algorithm, masked (run to the slowest lane)"), ("unif", "fixed-length 3-point ladder (no data-dependent control)")):
    v = res[k]
    print(f"lockstep work / scalar work, {name}: mean {statistics.mean(v):.2f}x  (p95 {sorted(v)[int(.95*len(v))]:.2f}x)")
share = statistics.mean(cyc) / 8.57e6
for k in ("same", "unif"):
    infl = statistics.mean(res[k])
    print(f"  -> effect on whole-verify lockstep speedup (3.3x elsewhere): this stage is {share*100:.1f}% of verify; "
          f"overall {1/((1-share)/3.3 + share*infl/3.3):.2f}x")
