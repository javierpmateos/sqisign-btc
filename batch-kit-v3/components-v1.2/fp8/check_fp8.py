#!/usr/bin/env python3
"""Generate inputs for test_fp8 and verify its outputs exactly with Python integers.
Usage: python3 check_fp8.py gen N_BATCHES   |   python3 check_fp8.py check"""
import os, random, struct, sys

p = 3 * 2**324 - 1
M52 = 2**52 - 1
R364 = pow(2**364, -1, p)
R384 = pow(2**384, -1, p)
CHAIN = 1000

def l52(x): return [(x >> (52 * i)) & M52 for i in range(7)]
def l64(x): return [(x >> (64 * i)) & (2**64 - 1) for i in range(6)]
def v52(ls): return sum(v << (52 * i) for i, v in enumerate(ls))

def gen(nb):
    rnd = random.Random(20261202)
    edge = [0, 1, 2, p - 1, p, p + 1, 2 * p - 1, 2**340 - 1, 2**339, 2**312 - 1, 2**324, M52]
    pairs = []
    for n in range(nb):
        batch = []
        for k in range(8):
            if n < 6:                                   # first batches: edge cases (all combinations sampled)
                a, b = rnd.choice(edge), rnd.choice(edge)
            elif n % 3 == 0:                           # values up to the 2^340 input bound
                a, b = rnd.randrange(2**340), rnd.randrange(2**340)
            else:
                a, b = rnd.randrange(p), rnd.randrange(p)
            batch.append((a, b))
        pairs.append(batch)
    with open("in.bin", "wb") as f:
        f.write(struct.pack("<Q", nb))
        for batch in pairs:
            for a, _ in batch: f.write(struct.pack("<7Q", *l52(a)))
            for _, b in batch: f.write(struct.pack("<7Q", *l52(b)))
            for a, _ in batch: f.write(struct.pack("<6Q", *l64(a % p)))
            for _, b in batch: f.write(struct.pack("<6Q", *l64(b % p)))
    with open("pairs.txt", "w") as f:
        for batch in pairs:
            for a, b in batch: f.write(f"{a:x} {b:x}\n")
    print(f"generated {nb} batches = {nb*8} pairs")

def check():
    pairs = [tuple(int(x, 16) for x in line.split()) for line in open("pairs.txt")]
    data = open("out.bin", "rb").read()
    off = 0
    def rd(n):
        nonlocal off
        v = struct.unpack_from(f"<{n}Q", data, off); off += 8 * n; return v
    errs = {"mul": 0, "add": 0, "sub": 0, "official": 0, "cross": 0, "limb>2^52": 0, "mul>=2p": 0}
    maxmul = 0; skipped = [0]
    nb = len(pairs) // 8
    for n in range(nb):
        batch = pairs[8 * n: 8 * n + 8]
        mul = [rd(7) for _ in range(8)]; add = [rd(7) for _ in range(8)]; sub = [rd(7) for _ in range(8)]
        off6 = [rd(6) for _ in range(8)]
        for k, (a, b) in enumerate(batch):
            sub_ok_input = b < 4 * p                    # documented precondition of fp8_sub
            if not sub_ok_input: errs.setdefault("sub skipped (b>=4p)", 0); skipped[0] += 1
            for ls in ((mul[k], add[k], sub[k]) if sub_ok_input else (mul[k], add[k])):
                if any(v > M52 for v in ls): errs["limb>2^52"] += 1
            m = v52(mul[k]); maxmul = max(maxmul, m)
            if m % p != a * b * R364 % p: errs["mul"] += 1
            if m >= 2 * p: errs["mul>=2p"] += 1
            if v52(add[k]) != a + b: errs["add"] += 1
            if sub_ok_input and v52(sub[k]) != a - b + 4 * p: errs["sub"] += 1
            o = sum(v << (64 * i) for i, v in enumerate(off6[k]))
            if o % p != (a % p) * (b % p) * R384 % p: errs["official"] += 1
            if m % p != o * 2**20 % p: errs["cross"] += 1
    chain = [rd(7) for _ in range(8)]
    chain_err = 0
    for k, (a, b) in enumerate(pairs[:8]):
        x = a
        for _ in range(CHAIN): x = x * b * R364 % p
        if v52(chain[k]) % p != x or any(v > M52 for v in chain[k]) or v52(chain[k]) >= 2 * p: chain_err += 1
    total = nb * 8
    errs.pop("sub skipped (b>=4p)", None)
    print(f"elements checked: {total}  (sub checked on {total - skipped[0]}; skipped {skipped[0]} with b >= 4p, outside its contract)")
    for k, v in errs.items(): print(f"  {k:12s} errors: {v}")
    print(f"  chained {CHAIN} mults (8 lanes) errors: {chain_err}")
    print(f"  max mul output / p = {maxmul / p:.6f}  (must be < 2)")
    ok = all(v == 0 for v in errs.values()) and chain_err == 0
    print("RESULT:", "PASS" if ok else "FAIL")
    return ok

if __name__ == "__main__":
    if sys.argv[1] == "gen": gen(int(sys.argv[2]))
    else: sys.exit(0 if check() else 1)
