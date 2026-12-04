#!/usr/bin/env python3
"""
SQIsign-BTC: why the per-block OP_SQISIGN budget must be counted statically (paper Def. 4.1-4.2, Sec. 6.8).

A minimal block validator with
  * a script-execution cache keyed by wtxid (as Bitcoin Core's: a transaction whose scripts were already
    validated in the mempool is not re-executed when the block is connected), and
  * a simulated multi-threaded mode (input checks run in a random interleaving, as with a parallel check queue).

Rules compared
  EXEC   (first v1.0 draft, Def. 4.1 step 7): one budget unit is charged when OP_SQISIGN EXECUTES with a
         non-empty signature; the block fails when the running count exceeds Q.
  STATIC (alternative considered and discarded): before any script runs, every input spending a tapscript leaf
         costs 1 unit if the revealed leaf CONTAINS the opcode OP_SQISIGN (found by parsing opcodes, not by
         searching for the byte 0xd0), whether or not that branch executes; a leaf with more than one OP_SQISIGN
         opcode is invalid; the block fails if the static sum exceeds Q. Execution charges nothing. "At most one
         verification with a non-empty signature per input" is kept. A unit can be consumed WITHOUT a signature.
  STATIC+REQ (this revision, Def. 4.2): STATIC, plus a per-input validity rule checked during execution: if the
         leaf contains OP_SQISIGN, the input is valid only if OP_SQISIGN executed exactly once with a non-empty
         signature that verified. This rule depends on the transaction alone, so caching it is sound; the block
         count stays static.

The warm cache is filled the way a mempool would fill it: a transaction enters it only if its scripts pass
when validated on their own under the same rule (the mempool applies no block budget).

Every executed OP_SQISIGN with a non-empty signature calls the REAL Round-3 verifier (fieldtest vserve). A few
keys and signatures are reused across inputs: what matters here is the accounting, not signature diversity.
The sighash is a fixed stand-in per key (as in btc_witness.py), not a real BIP-341 sighash.

Usage: python3 block_budget_sim.py > block_budget.txt
"""
import hashlib, os, random, subprocess, sys, time
from btc_witness import push, cs

HERE = os.path.dirname(os.path.abspath(__file__))
FT = os.path.join(HERE, "fieldtest")
Q = 500
OP_0, OP_1, OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF = 0x00, 0x51, 0x63, 0x64, 0x67, 0x68
OP_VERIFY, OP_DROP, OP_2DUP, OP_SWAP, OP_BOOLOR, OP_SQISIGN = 0x69, 0x75, 0x6e, 0x7c, 0x9b, 0xd0   # v1.1: OP_SUCCESS208
OP_SUCCESS209 = 0xd1                                         # a still-unassigned OP_SUCCESSx, for edge case (ii)
# BIP-342 OP_SUCCESSx set, minus the opcode this soft fork assigns
OP_SUCCESS = ({80, 98} | set(range(126, 130)) | set(range(131, 135)) | {137, 138, 141, 142} | set(range(149, 154))
              | set(range(187, 255))) - {OP_SQISIGN}
PUSHDATA1, PUSHDATA2, PUSHDATA4 = 0x4c, 0x4d, 0x4e

# ---------------------------------------------------------------- real verifier (one long-lived process)
class Verifier:
    def __init__(self):
        self.p = subprocess.Popen([FT, "vserve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.calls = 0
    def __call__(self, pk, sig, msg):
        self.calls += 1
        self.p.stdin.write(f"{pk.hex()} {sig.hex()} {msg.hex()}\n"); self.p.stdin.flush()
        return self.p.stdout.readline().strip() == "1"

def signmsg(msg):
    out = subprocess.run([FT, "signmsg", msg.hex()], capture_output=True, text=True, check=True).stdout
    d = dict(l.split("=", 1) for l in out.split())
    return bytes.fromhex(d["pk"]), bytes.fromhex(d["sig"])

# ---------------------------------------------------------------- script parsing (opcodes, not bytes)
def parse_prefix(script):
    """Decode a tapscript into (opcode, pushdata) pairs, left to right, stopping at the first push that would extend
    past the end. Returns (ops, complete)."""
    ops, i = [], 0
    while i < len(script):
        op = script[i]; i += 1
        if 1 <= op <= 75: n = op
        elif op == PUSHDATA1: n = script[i] if i < len(script) else 1 << 30; i += 1
        elif op == PUSHDATA2: n = int.from_bytes(script[i:i+2], "little") if i + 2 <= len(script) else 1 << 30; i += 2
        elif op == PUSHDATA4: n = int.from_bytes(script[i:i+4], "little") if i + 4 <= len(script) else 1 << 30; i += 4
        else: ops.append((op, None)); continue
        if i + n > len(script): return ops, False
        ops.append((op, script[i:i+n])); i += n
    return ops, True

def parse(script):
    ops, complete = parse_prefix(script)
    if not complete: raise ValueError("truncated push")
    return ops

def prescan_success(leaf):
    """BIP-342 pre-scan: True if a still-unassigned OP_SUCCESSx is met before any decoding failure."""
    ops, _ = parse_prefix(leaf)
    return any(d is None and op in OP_SUCCESS for op, d in ops)

def static_cost(leaf, depth=1):
    """Def. 4.1 (v1.4.2): (cost, valid_leaf).
    (iii) a P2MR depth-0 leaf is never executed (BIP-360: anyone-can-spend): cost 0, untouched.
    (ii)  v1.4.2: if the BIP-342 pre-scan meets a still-unassigned OP_SUCCESSx, the leaf is outside the definition:
          cost 0, and (a), (d) and (i) do not apply (v1.4.1 counted 1 unit here with nothing verified).
    (i)   decode left to right up to the first decoding failure; cost 1 iff that prefix contains OP_SQISIGN;
          a leaf whose prefix contains OP_SQISIGN but which does not decode completely is invalid.
    (a)   more than one OP_SQISIGN in the decoded prefix: invalid."""
    if depth == 0: return 0, True
    if prescan_success(leaf): return 0, True
    ops, complete = parse_prefix(leaf)
    n = sum(1 for op, d in ops if op == OP_SQISIGN and d is None)
    return (1 if n else 0), (n <= 1 and (complete or n == 0))

def naive_byte_count(leaf):            # what a byte search would see (WRONG: counts 0xbb inside pushes / lengths)
    return leaf.count(bytes([OP_SQISIGN]))

# ---------------------------------------------------------------- minimal tapscript interpreter
class BlockFail(Exception): pass

def run_input(leaf, wstack, msg, verifier, rule, counter, budget=True, depth=1):
    """Execute one tapscript input. Returns (ok, why). Under EXEC, increments counter[0] and raises BlockFail
    when the running block count exceeds Q (Def. 4.1 step 7 of the first draft)."""
    if depth == 0: return True, "P2MR depth 0: not executed, succeeds (BIP-360)"
    # BIP-342 pre-scan: first remaining OP_SUCCESSx -> unconditional success (even if later bytes fail to decode);
    # first truncated push -> fail. (ii), v1.4.2: such a leaf costs 0 and (a), (d), (i) do not apply.
    ops, complete = parse_prefix(leaf)
    for op, d in ops:
        if d is None and op in OP_SUCCESS: return True, f"OP_SUCCESS{op} (BIP-342): succeeds, (d) waived"
    if not complete: return False, "push extends past end of script (BIP-342)"
    st, execs, sqi_done = list(wstack), [], False
    for op, data in ops:
        active = all(execs)
        if op in (OP_IF, OP_NOTIF):
            if active:
                if not st: return False, "IF on empty stack"
                v = st.pop()
                if v not in (b"", b"\x01"): return False, "MINIMALIF"
                execs.append((v == b"\x01") == (op == OP_IF))
            else: execs.append(False)
            continue
        if op == OP_ELSE:
            if not execs: return False, "ELSE without IF"
            execs[-1] = not execs[-1]; continue
        if op == OP_ENDIF:
            if not execs: return False, "ENDIF without IF"
            execs.pop(); continue
        if not active: continue
        if data is not None: st.append(data); continue
        if op == OP_0: st.append(b""); continue
        if op == OP_1: st.append(b"\x01"); continue
        if op == OP_DROP:
            if not st: return False, "DROP on empty stack"
            st.pop(); continue
        if op == OP_2DUP:
            if len(st) < 2: return False, "2DUP"
            st += st[-2:]; continue
        if op == OP_SWAP:
            if len(st) < 2: return False, "SWAP"
            st[-1], st[-2] = st[-2], st[-1]; continue
        if op == OP_VERIFY:
            if not st or not any(st.pop()): return False, "VERIFY failed"
            continue
        if op == OP_BOOLOR:
            if len(st) < 2: return False, "BOOLOR"
            a, b = st.pop(), st.pop(); st.append(b"\x01" if any(a) or any(b) else b""); continue
        if op == OP_SQISIGN:                                   # Def. 4.1 (steps 1-7; first draft also charged here)
            if len(st) < 2: return False, "SQISIGN: < 2 stack items"
            pk, sig = st.pop(), st.pop()
            if len(pk) != 83: return False, "SQISIGN: |pk| != 83"
            if len(sig) == 0: st.append(b""); continue
            if len(sig) != 200: return False, "SQISIGN: |sig| != 200"
            if sqi_done: return False, "SQISIGN: second non-empty verification in one input"
            sqi_done = True
            if rule == "EXEC":
                counter[0] += 1
                if budget and counter[0] > Q: raise BlockFail(f"budget exceeded during execution ({counter[0]} > {Q})")
            if not verifier(pk, sig, msg): return False, "SQISIGN: verification failed"
            st.append(b"\x01"); continue
        return False, f"unsupported opcode {op:#x}"
    if execs: return False, "unbalanced IF"
    if rule == "STATIC+REQ" and static_cost(leaf, depth)[0] and not sqi_done:
        return False, "leaf contains OP_SQISIGN but no non-empty verification executed"
    return (len(st) == 1 and any(st[0])), f"final stack depth {len(st)}"

# ---------------------------------------------------------------- transactions and blocks
def sha256d(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()

class Tx:
    """Inputs: list of (leaf, witness_stack, sighash_msg). Serialization is BIP-144-shaped; only the wtxid matters."""
    def __init__(self, inputs, nonce):
        self.inputs = inputs
        body = b"".join(sha256d(nonce + bytes([k])) + b"\x00\x00\x00\x00" + b"\x00" + b"\xff" * 4
                        for k in range(len(inputs)))
        wit = b"".join(cs(len(ws) + 2) + b"".join(cs(len(x)) + x for x in ws) + cs(len(leaf)) + leaf + b"\x21\xc1" + bytes(32)
                       for leaf, ws, _ in inputs)
        raw = (b"\x02\x00\x00\x00\x00\x01" + cs(len(inputs)) + body + b"\x01" + b"\x00" * 8 + b"\x22" + b"\x52\x20" +
               b"\x00" * 32 + wit + b"\x00" * 4)
        self.wtxid = sha256d(raw)

def mempool_accept(tx, rule, verifier):
    """Scripts of one transaction on their own (no block budget), as at mempool acceptance."""
    if rule != "EXEC" and any(not static_cost(leaf)[1] for leaf, _, _ in tx.inputs): return False
    return all(run_input(leaf, ws, msg, verifier, rule, [0], budget=False)[0] for leaf, ws, msg in tx.inputs)

def validate_block(txs, rule, cache, verifier, order_rng=None):
    """Returns dict(verdict, reason, units, verifies, ms). cache: set of wtxids already validated (mempool)."""
    calls0, t0 = verifier.calls, time.perf_counter()
    res = lambda v, why, units: dict(verdict=v, reason=why, units=units, verifies=verifier.calls - calls0,
                                     ms=1000 * (time.perf_counter() - t0))
    if rule in ("STATIC", "STATIC+REQ"):                       # context check before any script runs
        units = 0
        for tx in txs:
            for leaf, _, _ in tx.inputs:
                c, ok = static_cost(leaf)
                if not ok: return res("REJECT", "leaf with more than one OP_SQISIGN", units)
                units += c
        if units > Q: return res("REJECT", f"static cost {units} > {Q}", units)
    jobs = [(tx, k) for tx in txs if tx.wtxid not in cache for k in range(len(tx.inputs))]
    if order_rng is not None: order_rng.shuffle(jobs)          # simulated parallel check queue
    counter = [0]
    try:
        for tx, k in jobs:
            leaf, ws, msg = tx.inputs[k]
            ok, why = run_input(leaf, ws, msg, verifier, rule, counter)
            if not ok: return res("REJECT", f"script failed: {why}", counter[0] if rule == "EXEC" else units)
    except BlockFail as e:
        return res("REJECT", str(e), counter[0])
    return res("ACCEPT", "ok", counter[0] if rule == "EXEC" else units)

# ---------------------------------------------------------------- main
def main():
    rng = random.Random(20261127)
    keys = []                                                   # (pk, sig, msg): real Round-3 bytes
    while len(keys) < 6 or not any(OP_SQISIGN in pk for pk, _, _ in keys):
        msg = hashlib.sha256(b"block-budget-sim stand-in sighash %d" % len(keys)).digest()
        pk, sig = signmsg(msg); keys.append((pk, sig, msg))
    verifier = Verifier()
    assert all(verifier(pk, sig, m) for pk, sig, m in keys)
    kbb = next(k for k in keys if OP_SQISIGN in k[0])           # a real key whose bytes contain the opcode byte
    pk0, sig0, m0 = keys[0]

    leaves = {
        "std":   ("<pk> OP_SQISIGN (standard leaf)", push(pk0) + bytes([OP_SQISIGN]), [sig0], m0),
        "stdbb": ("<pk> OP_SQISIGN, pk bytes contain 0xd0", push(kbb[0]) + bytes([OP_SQISIGN]), [kbb[1]], kbb[2]),
        "if":    ("OP_IF <pk> OP_SQISIGN OP_ELSE OP_1 OP_ENDIF, ELSE taken",
                  bytes([OP_IF]) + push(pk0) + bytes([OP_SQISIGN, OP_ELSE, OP_1, OP_ENDIF]), [b""], m0),
        "push":  ("<32 B containing 0xd0> OP_DROP OP_1 (no OP_SQISIGN)",
                  push(bytes([OP_SQISIGN]) * 32) + bytes([OP_DROP, OP_1]), [], m0),
        "pd187": ("<208 B push: PUSHDATA1 length byte = 0xd0> OP_DROP OP_1",
                  push(bytes(OP_SQISIGN)) + bytes([OP_DROP, OP_1]), [], m0),
        "two":   ("<pk> OP_2DUP OP_SQISIGN OP_VERIFY OP_SQISIGN (two opcodes)",
                  push(pk0) + bytes([OP_2DUP, OP_SQISIGN, OP_VERIFY, OP_SQISIGN]), [sig0], m0),
        "multi": ("<pk1> OP_SQISIGN OP_SWAP <pk2> OP_SQISIGN OP_BOOLOR (1-of-2)",
                  push(keys[1][0]) + bytes([OP_SQISIGN, OP_SWAP]) + push(keys[2][0]) + bytes([OP_SQISIGN, OP_BOOLOR]),
                  [b"", keys[1][1]], keys[1][2]),
        "trunc": ("(i) <pk> OP_SQISIGN <truncated push>",
                  push(pk0) + bytes([OP_SQISIGN, PUSHDATA1, 40]) + bytes(10), [sig0], m0),
        "trunc0": ("(i) <truncated push> (no OP_SQISIGN decoded)",
                  bytes([PUSHDATA1, 200]) + bytes(10) + bytes([OP_SQISIGN]), [], m0),
        "succ":  ("(ii) <pk> OP_SQISIGN OP_SUCCESS209, no signature",
                  push(pk0) + bytes([OP_SQISIGN, OP_SUCCESS209]), [b""], m0),
        "succ2": ("(ii) OP_SUCCESS209 OP_SQISIGN (2 bytes), no signature",
                  bytes([OP_SUCCESS209, OP_SQISIGN]), [], m0),
        "succt": ("(ii) OP_SUCCESS209 <truncated push> OP_SQISIGN",
                  bytes([OP_SUCCESS209, PUSHDATA1, 200]) + bytes(4) + bytes([OP_SQISIGN]), [], m0),
        "d0":    ("(iii) P2MR depth 0: <pk> OP_SQISIGN, no signature",
                  push(pk0) + bytes([OP_SQISIGN]), [b""], m0),
    }
    DEPTH = {"d0": 0}

    print("SQIsign-BTC block budget simulation (block_budget_sim.py); real Round-3 verifier via fieldtest vserve")
    print(f"Q = {Q}; {len(keys)} real keys/signatures reused across inputs; stand-in sighash per key\n")
    print("== 1. Per-leaf cost: STATIC (opcode parse) vs naive byte search vs EXEC (charged during execution) ==")
    print(f"  {'leaf':62s} {'bytes':>5s} {'0xd0 bytes':>10s} {'STATIC cost':>11s} {'leaf valid':>10s} {'EXEC units':>10s}  "
          f"{'EXEC script':>11s} {'STATIC+REQ':>10s}")
    for key in ("std", "stdbb", "if", "push", "pd187", "two", "multi", "trunc", "trunc0", "succ", "succ2", "succt", "d0"):
        name, leaf, ws, msg = leaves[key]
        dp = DEPTH.get(key, 1)
        c, ok = static_cost(leaf, dp); cnt = [0]
        try: r, why = run_input(leaf, ws, msg, verifier, "EXEC", cnt, depth=dp)
        except BlockFail as e: r, why = False, str(e)
        r2, why2 = run_input(leaf, ws, msg, verifier, "STATIC+REQ", [0], depth=dp) if ok else (False, "leaf invalid")
        print(f"  {name:62s} {len(leaf):5d} {naive_byte_count(leaf):10d} {c:11d} {'yes' if ok else 'NO':>10s} "
              f"{cnt[0]:10d}  {'success' if r else 'fail':>11s} {'valid' if r2 else 'INVALID':>10s}  "
              f"(EXEC: {why}; STATIC+REQ: {why2})")
    print("  STATIC and STATIC+REQ: the leaf with two OP_SQISIGN opcodes and the 1-of-2 leaf are invalid whatever the")
    print("  witness; a byte search would also mis-price the 0xd0-in-pk, 0xd0-in-push and PUSHDATA1-208 leaves.")
    print("  Edge cases (Def. 4.1, v1.4.2): (i) a leaf that decodes OP_SQISIGN and then fails to decode is invalid; (ii) another")
    print("  OP_SUCCESSx makes the input succeed (BIP-342) and, v1.4.2, the leaf costs 0 (v1.4.1 counted 1 unit with nothing")
    print("  verified, so a 2-byte leaf could consume a unit); (iii) depth-0 P2MR: cost 0, not run.")
    print("  STATIC+REQ additionally invalidates the unexecuted-branch input (it would consume a unit without a signature).\n")

    def std_input(i):
        pk, sig, m = keys[i % len(keys)]
        return (push(pk) + bytes([OP_SQISIGN]), [sig], m)
    def make_block(n_std, extra=None, seed=0):
        r = random.Random(seed); txs, left, j = [], n_std, 0
        while left:                                             # transactions with 1-3 SQIsign inputs
            k = min(left, r.choice((1, 1, 1, 2, 3)))
            txs.append(Tx([std_input(j + t) for t in range(k)], b"blk%d-%d" % (seed, len(txs)))); j += k; left -= k
        if extra:
            _, leaf, ws, msg = leaves[extra]; txs.append(Tx([(leaf, ws, msg)], b"extra-" + extra.encode()))
        return txs

    blocks = [("499 SQIsign inputs", make_block(499, seed=1)),
              ("500 SQIsign inputs", make_block(500, seed=2)),
              ("501 SQIsign inputs", make_block(501, seed=3)),
              ("500 + 1 input with OP_SQISIGN in an unexecuted branch", make_block(500, "if", seed=4)),
              ("499 + 1 input with OP_SQISIGN in an unexecuted branch", make_block(499, "if", seed=6)),
              ("500 + 1 input with 0xd0 only inside a push", make_block(500, "push", seed=5)),
              ("499 + 1 input with OP_SQISIGN and OP_SUCCESS209", make_block(499, "succ", seed=9)),
              ("500 + 1 input with OP_SQISIGN and OP_SUCCESS209", make_block(500, "succ", seed=10))]
    # cache contents: the transactions a node saw in its mempool (all, or a random half) AND that passed
    modes = [("cold cache", lambda txs: [], None),
             ("warm cache (all txs from mempool)", lambda txs: txs, None),
             ("warm 50% (random half from mempool)", lambda txs: random.Random(7).sample(txs, len(txs) // 2), None),
             ("random order, cold, seed 1", lambda txs: [], 1),
             ("random order, cold, seed 2", lambda txs: [], 2),
             ("random order, warm 50%, seed 3", lambda txs: random.Random(8).sample(txs, len(txs) // 2), 3)]

    print("== 2. Block validation: verdict / budget units counted / real SQIsign verifications executed ==")
    summary = {}
    for bname, txs in blocks:
        n_in = sum(len(t.inputs) for t in txs)
        print(f"-- block: {bname} ({len(txs)} txs, {n_in} inputs)")
        for rule in ("EXEC", "STATIC", "STATIC+REQ"):
            verdicts = set()
            accepted = {t.wtxid for t in txs if mempool_accept(t, rule, verifier)}   # mempool validation (precomputed)
            for mname, cachef, oseed in modes:
                cache = {t.wtxid for t in cachef(txs)} & accepted
                r = validate_block(txs, rule, cache, verifier, random.Random(oseed) if oseed else None)
                verdicts.add(r["verdict"])
                print(f"   {rule:10s} {mname:38s} {r['verdict']:6s} units {r['units']:4d}  verifies {r['verifies']:4d}  "
                      f"{r['ms']:8.0f} ms  ({r['reason']})")
            summary[(bname, rule)] = verdicts
    print("\n== 3. Summary: is the verdict the same in every mode? ==")
    for bname, _ in blocks:
        cells = []
        for rule in ("EXEC", "STATIC", "STATIC+REQ"):
            v = summary[(bname, rule)]
            cells.append(f"{rule}: " + (f"always {next(iter(v))}" if len(v) == 1 else "DIVERGES (" + "/".join(sorted(v)) + ")"))
        print(f"  {bname:56s} " + "   ".join(f"{c:28s}" for c in cells))
    print(f"\nreal verifier calls in this run: {verifier.calls}")

if __name__ == "__main__":
    main()
