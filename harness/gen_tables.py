#!/usr/bin/env python3
"""Build the LaTeX rows of the block-validator tables (Tables budgetsim, leafcost) and of the rejw rows directly
from the raw outputs, so the paper cannot drift from them. check_numbers.py re-derives the same rows.
Usage: python3 gen_tables.py  (prints rows; used once to fill the paper, and imported by check_numbers.py)"""
import os, re
H = os.path.dirname(os.path.abspath(__file__))
rd = lambda f: open(os.path.join(H, f)).read()

BLOCKS = [("499 SQIsign inputs", "499 \\SQIsign{} inputs"),
          ("500 SQIsign inputs", "500 \\SQIsign{} inputs"),
          ("501 SQIsign inputs", "501 \\SQIsign{} inputs"),
          ("500 + 1 input with OP_SQISIGN in an unexecuted branch", "500 + 1 unexecuted branch"),
          ("499 + 1 input with OP_SQISIGN in an unexecuted branch", "499 + 1 unexecuted branch"),
          ("500 + 1 input with 0xd0 only inside a push", "500 + 1 leaf with \\texttt{0xd0} only in a push"),
          ("499 + 1 input with OP_SQISIGN and OP_SUCCESS209", "499 + 1 leaf with \\opsqi{} and \\texttt{OP\\_SUCCESS209}"),
          ("500 + 1 input with OP_SQISIGN and OP_SUCCESS209", "500 + 1 leaf with \\opsqi{} and \\texttt{OP\\_SUCCESS209}")]
LEAVES = [("<pk> OP_SQISIGN (standard leaf)", "\\texttt{<pk> OP\\_SQISIGN}"),
          ("<pk> OP_SQISIGN, pk bytes contain 0xd0", "\\texttt{<pk> OP\\_SQISIGN}, $pk$ containing a \\texttt{0xd0} byte"),
          ("OP_IF <pk> OP_SQISIGN OP_ELSE OP_1 OP_ENDIF, ELSE taken", "\\texttt{OP\\_IF <pk> OP\\_SQISIGN OP\\_ELSE OP\\_1 OP\\_ENDIF}, else taken"),
          ("<32 B containing 0xd0> OP_DROP OP_1 (no OP_SQISIGN)", "\\texttt{<32 bytes of 0xd0> OP\\_DROP OP\\_1}"),
          ("<208 B push: PUSHDATA1 length byte = 0xd0> OP_DROP OP_1", "\\texttt{<208-byte push> OP\\_DROP OP\\_1} (length byte \\texttt{0xd0})"),
          ("<pk> OP_2DUP OP_SQISIGN OP_VERIFY OP_SQISIGN (two opcodes)", "\\texttt{<pk> OP\\_2DUP OP\\_SQISIGN OP\\_VERIFY OP\\_SQISIGN}"),
          ("<pk1> OP_SQISIGN OP_SWAP <pk2> OP_SQISIGN OP_BOOLOR (1-of-2)", "\\texttt{<pk1> OP\\_SQISIGN OP\\_SWAP <pk2> OP\\_SQISIGN OP\\_BOOLOR}"),
          ("(i) <pk> OP_SQISIGN <truncated push>", "(i) \\texttt{<pk> OP\\_SQISIGN} + truncated push"),
          ("(ii) <pk> OP_SQISIGN OP_SUCCESS209, no signature", "(ii) \\texttt{<pk> OP\\_SQISIGN OP\\_SUCCESS209}, no signature"),
          ("(ii) OP_SUCCESS209 OP_SQISIGN (2 bytes), no signature", "(ii) \\texttt{OP\\_SUCCESS209 OP\\_SQISIGN}, no signature"),
          ("(iii) P2MR depth 0: <pk> OP_SQISIGN, no signature", "(iii) \\texttt{<pk> OP\\_SQISIGN} at P2MR depth 0, no signature")]

def budget_rows():
    bb = rd("block_budget.txt")
    out = []
    for blk, label in BLOCKS:
        i = bb.index(f"-- block: {blk}"); j = bb.find("\n-- block", i + 5); j = bb.index("== 3") if j < 0 else j
        sec = bb[i:j]
        def letters(rule):
            return [x[0] for x in re.findall(rf"\n   {re.escape(rule)}\s+.+?\s+(ACCEPT|REJECT) units", sec)]
        ex, st, rq = letters("EXEC"), letters("STATIC"), letters("STATIC+REQ")
        assert len(ex) == len(st) == len(rq) == 6 and len(set(st)) == 1 and len(set(rq)) == 1, blk
        exs = f"{ex[0]} / {ex[1]} / {ex[2]} / {ex[3]} / {ex[4]} / {ex[5]}"
        if len(set(ex)) > 1: exs = f"\\textbf{{{exs}}}"
        out.append(f"{label} & {exs} & {st[0]} & {rq[0]} \\\\")
    return out

def leaf_rows():
    bb = rd("block_budget.txt")
    rows = {m[0]: m for m in re.findall(r"\n  (\S.*?)\s+(\d+)\s+(\d+)\s+(\d)\s+(yes|NO)\s+(\d)\s+(success|fail)\s+(valid|INVALID)", bb)}
    out = []
    for name, label in LEAVES:
        r = rows[name]
        if r[4] == "NO":
            reason = "(a)" if "two" in name or "1-of-2" in name else "(i)"
            cost, exe, valid = "---", "---", f"no, {reason}"
        else:
            cost, exe = r[3], r[5]
            valid = "yes" if r[7] == "valid" else "no, (d)"
        out.append(f"{label} & {r[2]} & {cost} & {exe} & {valid} \\\\")
    return out

def fmt(x, nd):
    return f"{x:,.{nd}f}".replace(",", "{,}")

def rejw_rows(fname, tag):
    rw = rd(fname)
    def row(lab):
        m = re.search(re.escape(lab) + r"\s+median\s+([\d.]+)\s+IQR \[\s*([\d.]+),\s*([\d.]+)\]\s+accepted \d+/\d+\s+median/valid-median ([\d.]+)", rw)
        return [float(x) for x in m.groups()]
    stg = dict(re.findall(r"\n  (valid sig[^\n]*?|valid signature \(accept\))\s{2,}stage (\d): 300/300", rw))
    names = {"6": "6. hash comparison", "5": "5. 2D isogeny chain"}
    out = []
    for lab, txt in (("valid signature (accept)", f"\\texttt{{rejw}} {tag}: valid signature (accepted)"),
                     ("message 1 bit flipped", "\\quad same signature, message 1 bit flipped"),
                     ("another user's key", "\\quad same signature, another user's $pk$"),
                     ("challenge byte altered", "\\quad same signature, challenge byte altered")):
        m_, q1, q3, r_ = row(lab)
        if lab.startswith("valid signature"):
            out.append(f"{txt} & --- & {fmt(m_, 0)} & [{fmt(q1, 0)}, {fmt(q3, 0)}] \\\\")
        else:
            st = stg["valid sig, " + lab]
            out.append(f"{txt} & {names[st]} & {fmt(m_, 0)} ({r_:.3f}) & [{fmt(q1, 0)}, {fmt(q3, 0)}] \\\\")
    return out

if __name__ == "__main__":
    print("\n".join(budget_rows())); print(); print("\n".join(leaf_rows())); print()
    print("\n".join(rejw_rows("rejw_wsl.txt", "run 1"))); print("\n".join(rejw_rows("rejw_wsl_r2.txt", "run 2")))
