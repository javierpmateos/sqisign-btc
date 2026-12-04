#!/usr/bin/env python3
"""Hypothetical verification-time reductions computed from the measured stage profile (vprof.txt).
Amdahl arithmetic only; nothing here was implemented or measured. Shares are the medians of the per-run shares
reported in vprof.txt (as in the paper's Table 8); the ratio of median stage time to median total is printed as a
cross-check. Usage: python3 vprof_whatif.py > vprof_whatif.txt"""
import os, re

H = os.path.dirname(os.path.abspath(__file__))
vp = open(os.path.join(H, "vprof.txt")).read()
share, med = {}, {}
for k in range(1, 7):
    m = re.search(rf"\n\s+{k} [^\n]*?median\s+([\d.]+)\s+IQR[^\n]*?share median\s+([\d.]+)%", vp)
    med[k], share[k] = float(m.group(1)), float(m.group(2)) / 100
tot = float(re.search(r"total \(stage 1 start \.\. 6 end\)\s+median\s+([\d.]+)", vp).group(1))

c, b = share[5], share[4]                       # 2D isogeny chain; canonical bases + matrix application
print("Hypothetical reductions of a valid SQIsign verification (Amdahl, from vprof.txt; NOT measured)")
print(f"inputs: 2D chain share {100*c:.1f}% (median of per-run shares; ratio of medians {100*med[5]/tot:.1f}%), "
      f"bases+matrix share {100*b:.1f}% (ratio of medians {100*med[4]/tot:.1f}%)")
for s in (2, 3):
    print(f"2D chain {s}x faster            -> total time reduced by {100*c*(1-1/s):.1f}%  (remaining {100*(1-c*(1-1/s)):.1f}%)")
print(f"bases + matrix eliminated      -> total time reduced by {100*b:.1f}%  (upper bound; ratio of medians {100*med[4]/tot:.1f}%)")
s_half = 1 / (1 - 0.5 / c)
print(f"2D chain speed-up needed to halve the total: {s_half:.2f}x  (chain alone; impossible if share <= 50%)")
print(f"2D chain removed entirely      -> total time reduced by {100*c:.1f}%  (limit)")
