#!/usr/bin/env python3
"""chain.bin (official snapshots) <-> 8-lane format.
convert: chain.bin -> chain_in.bin (per signature: Q1[0..4], Q2[0..4], inv_dual, inv_sqr in R=2^364 radix-52)
check:   chain_out.bin (per signature: inv_dual, dbl_data at the end of generic steps) vs official, exact mod p."""
import struct, sys
p = 3 * 2**324 - 1; M52 = 2**52 - 1
INV384 = pow(2**384, -1, p); INV364 = pow(2**364, -1, p)
SLOTS = 12; PT = 384
REC = 32 + 2 * SLOTS * PT + 2 * PT + 2 * PT + 8

def fp64(b, o): return sum(v << (64 * i) for i, v in enumerate(struct.unpack_from("<6Q", b, o))) * INV384 % p
def point(b, o): return [fp64(b, o + 48 * k) for k in range(8)]     # x.re x.im y.re ... t.im
def limbs52(x): return [(x >> (52 * i)) & M52 for i in range(7)]

d = open("chain.bin", "rb").read(); N = len(d) // REC

if sys.argv[1] == "convert":
    with open("chain_in.bin", "wb") as f:
        f.write(struct.pack("<Q", N))
        for r in range(N):
            b = r * REC; h = struct.unpack_from("<16H", d, b)
            assert h[:4] == (196, 9, 4, 0) and h[4:9] == (195, 97, 48, 24, 12)
            pts = [point(d, b + 32 + k * PT) for k in range(5)]                     # Q1[0..4]
            pts += [point(d, b + 32 + (SLOTS + k) * PT) for k in range(5)]          # Q2[0..4]
            pts += [point(d, b + 32 + 2 * SLOTS * PT), point(d, b + 32 + 2 * SLOTS * PT + PT)]
            for P in pts:
                for v in P: f.write(struct.pack("<7Q", *limbs52(v * 2**364 % p)))
    print("converted", N)
else:
    o = open("chain_out.bin", "rb").read(); bad = 0
    for r in range(N):
        b = r * REC + 32 + 2 * SLOTS * PT + 2 * PT
        want = point(d, b) + point(d, b + PT)
        got = []
        for k in range(16):
            ls = struct.unpack_from("<7q", o, (r * 16 + k) * 56)
            got.append(sum(v << (52 * i) for i, v in enumerate(ls)) * INV364 % p)
        bad += got != want
    print(f"end-of-chain state (inv_dual_null_point + dbl_data, 16 F_p values): {N - bad}/{N} signatures exact match")
