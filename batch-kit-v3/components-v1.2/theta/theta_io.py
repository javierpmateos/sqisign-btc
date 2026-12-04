#!/usr/bin/env python3
"""Convert dumped official theta_DBL calls to the 8-lane format, and check 8-lane outputs exactly.
Official record (1536 B): inv_sqr_null, inv_dual_null, in, out; each theta point = x,y,z,t; each fp2 = re,im;
each fp = 6 x uint64 little-endian, Montgomery form with R = 2^384 (value x stored as x*2^384 mod p, maybe < 2p).
8-lane format: Montgomery R = 2^364, radix 2^52, 7 limbs.
Usage:  theta_io.py convert dump.bin N   -> in8.bin, expect.txt
        theta_io.py check CHAIN           -> compares out8.bin (single step) and chain8.bin (CHAIN steps)"""
import struct, sys

p = 3 * 2**324 - 1
M52 = 2**52 - 1
INV384 = pow(2**384, -1, p)
INV364 = pow(2**364, -1, p)
REC = 1536

def fp_from64(b, off): return sum(v << (64 * i) for i, v in enumerate(struct.unpack_from("<6Q", b, off)))
def real_from_official(b, off): return fp_from64(b, off) * INV384 % p          # actual field element
def limbs52(x): return [(x >> (52 * i)) & M52 for i in range(7)]
def from52(ls): return sum(v << (52 * i) for i, v in enumerate(ls))

def point(b, off):          # -> list of 4 complex values as (re, im) actual field elements
    return [(real_from_official(b, off + 96 * c), real_from_official(b, off + 96 * c + 48)) for c in range(4)]

def m2(a, b): return ((a[0] * b[0] - a[1] * b[1]) % p, (a[0] * b[1] + a[1] * b[0]) % p)
def s2(a): return m2(a, a)
def had(P):
    x, y, z, t = P
    f = lambda u, v, w, q: tuple((u[k] + v[k] + w[k] + q[k]) % p for k in (0, 1))
    neg = lambda u: ((-u[0]) % p, (-u[1]) % p)
    return [f(x, y, z, t), f(x, neg(y), z, neg(t)), f(x, y, neg(z), neg(t)), f(x, neg(y), neg(z), t)]
def dbl(isq, idu, P):       # reference theta_DBL in the actual field (same formula as the official code)
    Q = [s2(c) for c in P]; Q = had(Q); Q = [s2(c) for c in Q]
    Q = [m2(a, b) for a, b in zip(Q, isq)]; Q = had(Q)
    return [m2(a, b) for a, b in zip(Q, idu)]

def convert(fn, n):
    d = open(fn, "rb").read()
    n = min(n, len(d) // REC) // 8 * 8
    ok_ref = 0
    with open("in8.bin", "wb") as fo, open("expect.txt", "w") as fe:
        fo.write(struct.pack("<Q", n))
        for r in range(n):
            base = r * REC
            pts = [point(d, base + 384 * k) for k in range(4)]   # isq, idu, in, out (actual values)
            isq, idu, P, out = pts
            ok_ref += dbl(isq, idu, P) == out                     # our formula reproduces the official output
            for pt in (isq, idu, P):
                for re, im in pt:
                    for v in (re, im):
                        fo.write(struct.pack("<7Q", *limbs52(v * 2**364 % p)))   # our Montgomery form
            fe.write(" ".join(f"{re:x},{im:x}" for re, im in out) + "\n")
    print(f"converted {n} real calls; Python reference formula == official output: {ok_ref}/{n}")

def read_out(fn, n):
    d = open(fn, "rb").read(); res = []; off = 0
    for r in range(n):
        pt = []
        for c in range(4):
            comp = []
            for _ in range(2):
                ls = struct.unpack_from("<7Q", d, off); off += 56
                comp.append(ls)
            pt.append(comp)
        res.append(pt)
    return res

def check(chain):
    exp = [[tuple(int(v, 16) for v in c.split(",")) for c in line.split()] for line in open("expect.txt")]
    n = len(exp)
    got = read_out("out8.bin", n)
    bad = 0; limb_bad = 0; maxv = 0
    for r in range(n):
        for c in range(4):
            for k in range(2):
                ls = got[r][c][k]
                if any(v > M52 for v in ls): limb_bad += 1
                v = from52(ls); maxv = max(maxv, v)
                if v * INV364 % p != exp[r][c][k]: bad += 1
    print(f"single step: {n} real calls x 8 coordinates; mismatches vs OFFICIAL output: {bad}; bad limbs: {limb_bad}; max value {maxv/p:.2f}p (bound 10p)")
    # chained: recompute in Python from the converted inputs
    d = open("in8.bin", "rb").read()
    def val(off): return from52(struct.unpack_from("<7Q", d, off)) * INV364 % p
    got_c = read_out("chain8.bin", 8); cbad = 0
    for lane in range(8):
        base = 8 + lane * 3 * 8 * 56
        pts = [[(val(base + (k * 8 + c * 2) * 56), val(base + (k * 8 + c * 2 + 1) * 56)) for c in range(4)] for k in range(3)]
        isq, idu, P = pts
        for _ in range(chain): P = dbl(isq, idu, P)
        for c in range(4):
            for k in range(2):
                if from52(got_c[lane][c][k]) * INV364 % p != P[c][k]: cbad += 1
    print(f"chain of {chain} doublings on 8 lanes: mismatches {cbad}")
    ok = bad == 0 and limb_bad == 0 and cbad == 0 and maxv < 10 * p
    print("RESULT:", "PASS" if ok else "FAIL"); return ok

if __name__ == "__main__":
    if sys.argv[1] == "convert": convert(sys.argv[2], int(sys.argv[3]))
    else: sys.exit(0 if check(int(sys.argv[2])) else 1)
