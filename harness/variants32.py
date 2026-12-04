#!/usr/bin/env python3
"""Size of the observed encoding class of a Round-3 NIST-I signature (paper v1.1, Sec. 7, review item C2).

For each fresh signature sigma: start from c = Canon(sigma) and from its S -> -S image (negate e1, e3 mod 2^197);
apply to each the 16 variants of Observations 7.1-7.2 (R -> [1+2^196]R on column 0, and +2^197 on any subset of
e1, e2, e3). Count the distinct strings, check that sigma itself is among them, and verify every one with the
official verifier. Every string that verifies and differs from sigma is an alternative encoding a third party can
produce without any key. Usage: python3 variants32.py [n] > variants32.txt  (needs ./fieldtest)"""
import os, subprocess, sys
from canon import canon, entries, pack

FT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fieldtest")
M197, B196, B197 = (1 << 197) - 1, 1 << 196, 1 << 197

def sign(m):
    d = dict(l.split("=", 1) for l in subprocess.run([FT, "signmsg", m.hex()], capture_output=True, text=True).stdout.split())
    return bytes.fromhex(d["pk"]), bytes.fromhex(d["sig"])

def ver(pk, s, m):
    return subprocess.run([FT, "verify", pk.hex(), s.hex(), m.hex()], capture_output=True, text=True).stdout.strip() == "1"

def neg_s(s):
    a, c, b, d = entries(s)
    return pack(s, [a, (-c) & M197, b, (-d) & M197])

def sixteen(s):
    a, c, b, d = entries(s)
    out = set()
    for mv in (0, 1):
        A, B = a, b
        if mv:
            if A & 1: A = (A + B196) & M197
            if B & 1: B = (B + B196) & M197
        for mask in range(8):
            E = [A, c, B, d]                              # encoding order e0, e1, e2, e3
            for i, e in enumerate((1, 2, 3)):
                if mask >> i & 1: E[e] |= B197
            out.add(pack(s, E))
    return out

def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    tot_distinct = tot_valid = has_orig = 0; mins = []
    for _ in range(n):
        m = os.urandom(32); pk, s = sign(m)
        c = canon(s)
        cls = sixteen(c) | sixteen(neg_s(c))
        valid = [v for v in cls if ver(pk, v, m)]
        tot_distinct += len(cls); tot_valid += len(valid); has_orig += s in cls
        mins.append(len([v for v in valid if v != s]))
    print(f"variants32: n={n} fresh signatures; class = 16 variants of Canon(sig) and 16 of its S->-S image")
    print(f"distinct strings per signature: {tot_distinct / n:.1f} (total {tot_distinct}); verified {tot_valid}/{tot_distinct}")
    print(f"original signature contained in its enumerated class: {has_orig}/{n}")
    print(f"alternative valid encodings per signature (excluding the original): min {min(mins)}, max {max(mins)}")

if __name__ == "__main__":
    main()
