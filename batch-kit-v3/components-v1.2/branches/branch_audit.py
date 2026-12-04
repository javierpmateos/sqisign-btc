#!/usr/bin/env python3
"""Find data-dependent branches in SQIsign Round-3 verification.
Run S: signature #0 verified 200 times.   Run D: 200 distinct signatures, once each.
Both execute 200 verifications. A branch whose taken-counts differ between S and D depends on the signature.
Output: branches.json (per-branch counts) and a ranked report."""
import gzip, json, os, glob, shutil, subprocess, sys, tempfile, collections

BUILD = os.environ.get("SQISIGN_BUILD_COV", "../the-sqisign/build-cov")
SRC = os.environ.get("SQISIGN_SRC", "../the-sqisign/src")

def collect(args):
    for f in glob.glob(f"{BUILD}/**/*.gcda", recursive=True): os.remove(f)
    out = subprocess.run(["./verify_only"] + args, capture_output=True, text=True); print(" ", " ".join(args), "->", out.stdout.strip())
    counts = {}
    tmp = tempfile.mkdtemp()
    for gcda in glob.glob(f"{BUILD}/**/*.gcda", recursive=True):
        subprocess.run(["gcov", "-j", "-b", "-c", "-o", os.path.dirname(gcda), gcda], cwd=tmp, capture_output=True)
    for jf in glob.glob(f"{tmp}/*.gcov.json.gz"):
        data = json.load(gzip.open(jf))
        for fobj in data["files"]:
            fn = fobj["file"]
            if not fn.startswith(SRC) and not fn.startswith("../") and "/src/" not in fn: continue
            for ln in fobj["lines"]:
                for bi, br in enumerate(ln.get("branches", [])):
                    key = (fn.split("/src/")[-1], ln["line_number"], ln.get("function_name", "?"), bi)
                    counts[key] = counts.get(key, 0) + br["count"]
    shutil.rmtree(tmp)
    return counts

print("run S (same signature x200) ...");  S = collect(["0", "1", "200"])
print("run D (200 distinct signatures) ..."); D = collect(["0", "200", "1"])

keys = set(S) | set(D)
div = collections.defaultdict(list)       # (file, line, func) -> list of (branch, S, D)
for k in keys:
    s, d = S.get(k, 0), D.get(k, 0)
    if s != d: div[k[:3]].append((k[3], s, d))
executed_lines = {k[:3] for k in keys if S.get(k, 0) or D.get(k, 0)}
print(f"\nbranch sites executed during verification: {len(executed_lines)}; data-dependent sites: {len(div)}")
rows = []
for (fn, line, func), brs in div.items():
    tot_s = sum(s for _, s, _ in brs); tot_d = sum(d for _, _, d in brs)
    rows.append((max(abs(s - d) for _, s, d in brs), fn, line, func, brs))
rows.sort(reverse=True)
src_cache = {}
def src_line(fn, line):
    p = os.path.join(SRC, fn)
    if p not in src_cache:
        try: src_cache[p] = open(p).read().split("\n")
        except Exception: src_cache[p] = []
    L = src_cache[p]; return L[line - 1].strip() if 0 < line <= len(L) else "?"
with open("report.txt", "w") as f:
    for diff, fn, line, func, brs in rows:
        s = "; ".join(f"b{b}: same={x} distinct={y}" for b, x, y in sorted(brs))
        f.write(f"{fn}:{line} [{func}]  {src_line(fn, line)}\n    {s}\n")
json.dump({"S": {"|".join(map(str, k)): v for k, v in S.items()}, "D": {"|".join(map(str, k)): v for k, v in D.items()}}, open("branches.json", "w"))
print(open("report.txt").read())
