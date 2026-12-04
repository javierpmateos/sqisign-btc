#!/usr/bin/env python3
"""glue.bin (official gluing ladder snapshots) <-> 8-lane format.
convert: -> glue_in.bin per signature: A24_E1.x, A24_E2.x, then for w in 0..3: T_w[0].P1 (x,z), T_w[0].P2 (x,z)
check:   glue_out.bin per signature: for w in 0..3, k in 1..5: P1.x P1.z P2.x P2.z  vs official, exact mod p."""
import struct, sys
p = 3 * 2**324 - 1; M52 = 2**52 - 1
INV384 = pow(2**384, -1, p); INV364 = pow(2**364, -1, p)
REC = 16 + 2 * 192 + 4 * 6 * 384
def fp64(b, o): return sum(v << (64 * i) for i, v in enumerate(struct.unpack_from("<6Q", b, o))) * INV384 % p
def fp2(b, o): return [fp64(b, o), fp64(b, o + 48)]
def limbs52(x): return [(x >> (52 * i)) & M52 for i in range(7)]
d = open("glue.bin", "rb").read(); N = len(d) // REC
def cp(r, w, k): return r * REC + 16 + 384 + (w * 6 + k) * 384     # couple point offset

if sys.argv[1] == "convert":
    with open("glue_in.bin", "wb") as f:
        f.write(struct.pack("<Q", N))
        for r in range(N):
            vals = fp2(d, r * REC + 16) + fp2(d, r * REC + 16 + 192)       # A24 x of E1, E2 (z normalized to 1)
            assert fp2(d, r * REC + 16 + 96) == [1, 0] and fp2(d, r * REC + 16 + 288) == [1, 0]
            for w in range(4):
                o = cp(r, w, 0)
                for c in range(4): vals += fp2(d, o + 96 * c)
                assert fp2(d, o + 96) == [1, 0]                           # kernel point normalized (z = 1)
            for v in vals: f.write(struct.pack("<7Q", *limbs52(v * 2**364 % p)))
    print("converted", N)
else:
    o = open("glue_out.bin", "rb").read(); bad = 0; per = 4 * 5 * 4 * 2
    for r in range(N):
        want = []
        for w in range(4):
            for k in range(1, 6):
                for c in range(4): want += fp2(d, cp(r, w, k) + 96 * c)
        got = [sum(v << (52 * i) for i, v in enumerate(struct.unpack_from("<7q", o, (r * per + j) * 56))) * INV364 % p
               for j in range(per)]
        bad += got != want
    print(f"gluing ladders (4 kernel points x 5 levels, P1 and P2): {N - bad}/{N} signatures exact match")
