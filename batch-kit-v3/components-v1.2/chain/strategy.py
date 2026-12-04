# Count DBL/eval of the official chain strategy (gluing rule + halving rule) and compare with the optimal
# strategy (SIDH-style DP) under measured costs. Counts are per kernel point pair (Q1,Q2 doubled/evaluated together).
from functools import lru_cache
import sys
sys.setrecursionlimit(10000)

def official(n=196):
    todo = [n]; dbl = ev = 0
    def build(rule):
        nonlocal dbl
        while todo[-1] != 1:
            k = rule(todo[-1]); dbl += k; todo.append(todo[-1] - k)
    build(lambda t: t // 2 if t >= 16 else t - 1)         # gluing_start_chain rule
    todo.pop(); ev += len(todo); todo[:] = [t - 1 for t in todo]   # gluing step pushes the stack
    g_dbl, g_ev = dbl, ev
    while todo and todo[-1]:
        build(lambda t: t // 2)                            # generic rule
        todo.pop(); ev += len(todo); todo[:] = [t - 1 for t in todo]
    return dbl, ev, dbl - g_dbl, ev - g_ev

def optimal(n, p, q):
    @lru_cache(None)
    def S(m):
        if m == 1: return 0.0
        return min(S(i) + S(m - i) + (m - i) * p + i * q for i in range(1, m))
    return S(n)

D, E, gD, gE = official()
print(f"official whole chain: {D} DBL, {E} eval   (generic part: {gD} DBL, {gE} eval  -> x2 points = {2*gD}, {2*gE})")
for label, p, q in (("8-lane", 629, 291), ("scalar (est.)", 2090, 1060)):
    off = D * p + E * q; opt = optimal(196, p, q)
    print(f"{label:14s} q/p={q/p:.2f}: official {off*2/1e6:.3f} Mcyc, optimal {opt*2/1e6:.3f} Mcyc  -> saving {100*(1-opt/off):.1f}%")
