"""Canonical encoding for SQIsign Round-3 NIST-I signatures w.r.t. the empirically observed equivalence class.
Matrix entries (little-endian, 25 B each) at sig[82:182]: e0=m00 (a), e1=m01 (c), e2=m10 (b), e3=m11 (d).
Observed: verifier invariant under (i) +2^197 on any entry (2-torsion on R or S), (ii) R -> [1+2^196]R.
Canon: (1) reduce every entry mod 2^197; (2) let u = a if a odd else b; if bit 196 of u is set, apply [1+2^196] to column 0
(i.e. add 2^196 mod 2^197 to every odd entry of column 0)."""
import sys
M197 = (1 << 197) - 1
def entries(s): return [int.from_bytes(s[82+25*e:107+25*e], 'little') for e in range(4)]
def pack(s, ents):
    b = bytearray(s)
    for e, v in enumerate(ents): b[82+25*e:107+25*e] = v.to_bytes(25, 'little')
    return bytes(b)
def canon(s):
    a, c, b, d = entries(s)
    a, b, c, d = a & M197, b & M197, c & M197, d & M197
    u = a if a & 1 else b
    if (u >> 196) & 1:
        if a & 1: a = (a + (1 << 196)) & M197
        if b & 1: b = (b + (1 << 196)) & M197
    return pack(s, [a, c, b, d])
def is_canonical(s): return canon(s) == s

if __name__ == "__main__":
    # Validate the canonical form on fresh signatures from the real implementation (needs ./fieldtest).
    import subprocess, os
    FT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fieldtest")
    def sign(m):
        d = dict(l.split("=", 1) for l in subprocess.run([FT, "signmsg", m.hex()], capture_output=True, text=True).stdout.split())
        return bytes.fromhex(d["pk"]), bytes.fromhex(d["sig"])
    def ver(pk, s, m):
        return subprocess.run([FT, "verify", pk.hex(), s.hex(), m.hex()], capture_output=True, text=True).stdout.strip() == "1"
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    ok = idem = coll = 0; total = valid = 0
    for _ in range(n):
        m = os.urandom(32); pk, s = sign(m); c = canon(s)
        ok += ver(pk, c, m); idem += canon(c) == c
        a, cc, b, d = entries(c); vs = set()
        for mask in range(8):
            for mv in (0, 1):
                A, B = a, b
                if mv:
                    if A & 1: A = (A + (1 << 196)) % (1 << 197)
                    if B & 1: B = (B + (1 << 196)) % (1 << 197)
                E = [A, cc, B, d]
                for i, e in enumerate((1, 2, 3)):
                    if mask >> i & 1: E[e] |= 1 << 197
                vs.add(pack(c, E))
        good = [v for v in vs if ver(pk, v, m)]; total += len(vs); valid += len(good)
        coll += len({canon(v) for v in good}) == 1
    print(f"n={n}: Canon verifies {ok}/{n}, idempotent {idem}/{n}, variants valid {valid}/{total}, all collapse {coll}/{n}")
