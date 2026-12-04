#!/usr/bin/env python3
"""BIP-340 verify cost, valid vs. invalid, on the same machine as `fieldtest reject` (libsecp256k1 via coincurve).
Per-call timings include Python call overhead, so they are an upper bound; the empty-call overhead is printed too.
Usage: taskset -c 2 python3 schnorr_reject.py [n]"""
import os, sys, time, random, platform
import coincurve
from coincurve import PrivateKey, PublicKeyXOnly

n = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
k1, k2 = PrivateKey(), PrivateKey()
x1, x2 = PublicKeyXOnly.from_secret(k1.secret), PublicKeyXOnly.from_secret(k2.secret)

def flip(b, i):
    b = bytearray(b); b[i] ^= 1 << random.randrange(8); return bytes(b)

def safe(pk, sig, m):
    try: return pk.verify(sig, m)
    except Exception: return False

cases = ["valid signature (accept)", "length 63 B", "R (bytes 0-31): 1 bit flipped",
         "s (bytes 32-63): 1 bit flipped", "another user's valid key", "wrong message", "empty Python call"]
T = {c: [] for c in cases}; A = {c: 0 for c in cases}
noop = lambda *a: False
for _ in range(50):                                   # warm-up
    m = os.urandom(32); x1.verify(k1.sign_schnorr(m), m)
for _ in range(n):
    m = os.urandom(32); s = k1.sign_schnorr(m)
    inputs = {cases[0]: (x1, s, m), cases[1]: (x1, s[:63], m), cases[2]: (x1, flip(s, random.randrange(32)), m),
              cases[3]: (x1, flip(s, 32 + random.randrange(32)), m), cases[4]: (x2, s, m),
              cases[5]: (x1, s, flip(m, 0))}
    order = cases[:]; random.shuffle(order)
    for c in order:
        if c == cases[6]:
            t0 = time.perf_counter_ns(); r = noop(x1, s, m); t = time.perf_counter_ns() - t0
        else:
            pk, sg, mm = inputs[c]
            t0 = time.perf_counter_ns(); r = safe(pk, sg, mm); t = time.perf_counter_ns() - t0
        T[c].append(t / 1e3); A[c] += bool(r)

print(f"coincurve {coincurve.__version__}, Python {platform.python_version()}")
print(f"BIP-340 verify cost by failure location (n={n} per case, random order, times in us, incl. Python overhead)")
for c in cases:
    v = sorted(T[c])
    print(f"  {c:32s} median {v[n//2]:8.2f}  IQR [{v[n//4]:8.2f}, {v[(3*n)//4]:8.2f}]  min {v[0]:8.2f}  max {v[-1]:9.2f}  accepted {A[c]}/{n}")
