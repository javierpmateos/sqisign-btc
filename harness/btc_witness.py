#!/usr/bin/env python3
"""
SQIsign-BTC field test, Bitcoin side.
1) Serializes real 1-in/1-out script-path spends carrying REAL SQIsign Round-3 pk/sig bytes and measures weight.
2) Validates P2MR (BIP-360 v0.12.1) script-path spends: Merkle path, and "If m = 0, succeed immediately" (depth-0
   trees are anyone-can-spend), to show why a single-leaf P2MR output is not a valid OP_SQISIGN construction.
3) Runs a minimal tapscript evaluator (only the opcodes needed) with BIP-341 leaf hashing and BIP-342 end-of-script
   rule, calling the real SQIsign verifier, to test the paper's v0.9 leaf design against an attacker.
"""
import hashlib, subprocess, sys, os, json

HERE = os.path.dirname(os.path.abspath(__file__))
FT = os.path.join(HERE, "fieldtest")
OP_SQISIGN = 0xd0            # paper v1.1: OP_SUCCESS208 (unassigned by any BIP as of 2026-11-28; 0xbb is BIP-443's CCV)
OP_1 = 0x51

def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()

def cs(n):  # compact size
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b'\xfd' + n.to_bytes(2, 'little')
    return b'\xfe' + n.to_bytes(4, 'little')

def push(b):
    n = len(b)
    if n <= 75: return bytes([n]) + b
    if n <= 255: return b'\x4c' + bytes([n]) + b
    return b'\x4d' + n.to_bytes(2, 'little') + b

def leaf_hash(script, ver=0xc0):
    return tagged("TapLeaf", bytes([ver]) + cs(len(script)) + script)

def sqisign(msg):
    out = subprocess.run([FT, "signmsg", msg.hex()], capture_output=True, text=True, check=True).stdout
    d = dict(l.split("=", 1) for l in out.split())
    return bytes.fromhex(d["pk"]), bytes.fromhex(d["sig"])

def sqi_verify(pk, sig, msg):
    out = subprocess.run([FT, "verify", pk.hex(), sig.hex(), msg.hex()], capture_output=True, text=True, check=True).stdout
    return out.strip() == "1"

def tx_weight(witness_items, spk_len=34):
    # version | marker,flag | vin(1) outpoint(36) scriptSig(0) seq(4) | vout(1) value(8) spk | witness | locktime
    base = 4 + 1 + 36 + 1 + 4 + 1 + 8 + 1 + spk_len + 4
    wit = 2 + cs(len(witness_items)).__len__() + sum(len(cs(len(i))) + len(i) for i in witness_items)
    w = base * 4 + wit
    return base, wit, w, -(-w // 4), 4_000_000 // w

# -------- minimal tapscript evaluator (only what we need) --------
def run_tapscript(script, stack, sighash_msg, opcode_def):
    """opcode_def: 'paper_v09' -> OP_SQISIGN pops pk and sig from stack, pushes nothing (as in the v0.9 paper, Def. 4.2)
                   'checksig'  -> OP_SQISIGN behaves like OP_CHECKSIG: pops pk (top) and sig, pushes 1/empty"""
    st = list(stack); i = 0
    while i < len(script):
        op = script[i]; i += 1
        if 1 <= op <= 75: st.append(script[i:i+op]); i += op; continue
        if op == 0x4c: n = script[i]; st.append(script[i+1:i+1+n]); i += 1 + n; continue
        if op == 0x4d: n = int.from_bytes(script[i:i+2], 'little'); st.append(script[i+2:i+2+n]); i += 2 + n; continue
        if op == OP_1: st.append(b'\x01'); continue
        if op == OP_SQISIGN:
            if opcode_def == 'paper_v09':      # witness order per paper: [pk | sig] with sig on top
                sig = st.pop(); pk = st.pop()
                if not sqi_verify(pk, sig, sighash_msg): return False, "verify failed"
            else:
                pk = st.pop(); sig = st.pop()
                st.append(b'\x01' if sqi_verify(pk, sig, sighash_msg) else b'')
            continue
        return False, f"unsupported op {op:#x}"
    ok = len(st) == 1 and any(st[0])            # BIP-342: exactly one element, true
    return ok, f"final stack depth {len(st)}"

def branch(a, b):
    return tagged("TapBranch", min(a, b) + max(a, b))

def p2mr_spend(root, witness, sighash_msg, opcode_def='checksig'):
    """BIP-360 v0.12.1 script-path validation (no annex): witness = [...stack, script, control]. Returns (ok, why)."""
    *stack, s, c = witness
    if len(c) < 1 or (len(c) - 1) % 32 or (len(c) - 1) // 32 > 128: return False, "bad control block size"
    if c[0] & 1 != 1: return False, "control byte low bit must be 1"
    v, m = c[0] & 0xfe, (len(c) - 1) // 32
    k = leaf_hash(s, v)
    for j in range(m): k = branch(k, c[1 + 32 * j: 33 + 32 * j])
    if k != root: return False, "Merkle root mismatch"
    if m == 0: return True, "depth 0: script NOT executed, validation succeeds (BIP-360: anyone-can-spend)"
    if v != 0xc0: return True, "unknown leaf version: succeeds"
    return run_tapscript(s, stack, sighash_msg, opcode_def)

def main():
    sighash = hashlib.sha256(b"field-test sighash: spend outpoint X").digest()   # stand-in for BIP-341 sighash
    pk_v, sig_v = sqisign(sighash)          # victim (legit owner)
    pk_a, sig_a = sqisign(sighash)          # attacker: fresh key, signs the same sighash
    assert len(pk_v) == 83 and len(sig_v) == 200
    res = {}

    print("=== 1. Witness weight with REAL SQIsign Round-3 bytes (pk %d B, sig %d B) ===" % (len(pk_v), len(sig_v)))
    ctrl_p2tr = bytes([0xc0]) + bytes(32)          # leaf version + internal key, 0 siblings
    ctrl_p2tr_1 = ctrl_p2tr + bytes(32)            # one sibling (e.g. backup SHRINCS/SLH-DSA leaf)
    ctrl_p2mr = bytes([0xc1])                      # BIP-360: 1 + 32*m, no internal key; m = 0 is ANYONE-CAN-SPEND
    ctrl_p2mr_1 = ctrl_p2mr + bytes(32)            # m = 1: the minimal valid P2MR construction (leaf + backup leaf)
    leaf_paper = bytes([OP_SQISIGN])
    leaf_ok = push(pk_v) + bytes([OP_SQISIGN])     # <pk> OP_SQISIGN  (OP_CHECKSIG-style)
    rows = [
        ("Schnorr P2TR key-path (baseline)", [bytes(64)]),
        ("Paper v0.9 leaf, P2TR (INSECURE)", [pk_v, sig_v, leaf_paper, ctrl_p2tr]),
        ("<pk> OP_SQISIGN, P2TR (pre-quantum key path)", [sig_v, leaf_ok, ctrl_p2tr]),
        ("<pk> OP_SQISIGN, P2TR +1 backup leaf (pre-quantum key path)", [sig_v, leaf_ok, ctrl_p2tr_1]),
        ("<pk> OP_SQISIGN, P2MR depth 0 (ANYONE-CAN-SPEND, invalid construction)", [sig_v, leaf_ok, ctrl_p2mr]),
        ("<pk> OP_SQISIGN, P2MR +1 backup leaf", [sig_v, leaf_ok, ctrl_p2mr_1]),
    ]
    print(f"{'construction':72s} {'base':>5s} {'wit':>5s} {'wu':>6s} {'vB':>5s} {'tx/block':>9s}")
    for name, items in rows:
        b, w, wu, vb, tpb = tx_weight(items)
        res[name] = dict(base=b, wit=w, wu=wu, vb=vb, tpb=tpb)
        print(f"{name:72s} {b:5d} {w:5d} {wu:6d} {vb:5d} {tpb:9d}")
    print("paper v0.9 claim: 630 wu / 158 vB / 6,349 tx/block (Round-2 sizes 64+148)")

    print("\n=== 2. Security of the paper's leaf script (v0.9 Def. 4.2: leaf = OP_SQISIGN, pk taken from witness) ===")
    lh_paper = leaf_hash(leaf_paper)
    print(f"leaf hash of 'OP_SQISIGN' (identical for EVERY user): {lh_paper.hex()}")
    ok_v, why_v = run_tapscript(leaf_paper, [pk_v, sig_v], sighash, 'paper_v09')
    ok_a, why_a = run_tapscript(leaf_paper, [pk_a, sig_a], sighash, 'paper_v09')
    print(f"owner spend   -> script {'SUCCEEDS' if ok_v else 'FAILS'} ({why_v})")
    print(f"attacker spend with HIS OWN key -> real SQIsign verify={sqi_verify(pk_a, sig_a, sighash)}; "
          f"script {'SUCCEEDS' if ok_a else 'FAILS'} ({why_a})")
    print("  -> as written it fails BIP-342 (empty stack) for everyone; with any 'fix' that leaves TRUE but keeps pk in the")
    print("     witness, the attacker's spend is accepted: the leaf commits to no key at all (anyone-can-spend).")
    ok_a2, _ = run_tapscript(leaf_paper + bytes([OP_1]), [pk_a, sig_a], sighash, 'paper_v09')
    print(f"  demo: leaf 'OP_SQISIGN OP_1' + attacker key -> {'SUCCEEDS (theft)' if ok_a2 else 'fails'}")

    print("\n=== 3. Correct design: leaf = <pk> OP_SQISIGN (CHECKSIG semantics) ===")
    ok1, w1 = run_tapscript(leaf_ok, [sig_v], sighash, 'checksig')
    ok2, w2 = run_tapscript(leaf_ok, [sig_a], sighash, 'checksig')
    tampered = bytearray(sig_v); tampered[100] ^= 1
    ok3, w3 = run_tapscript(leaf_ok, [bytes(tampered)], sighash, 'checksig')
    print(f"owner sig      -> {'SUCCEEDS' if ok1 else 'FAILS'} ({w1})")
    print(f"attacker sig   -> {'SUCCEEDS' if ok2 else 'FAILS'} ({w2})")
    print(f"tampered sig   -> {'SUCCEEDS' if ok3 else 'FAILS'} ({w3})")
    print("\n=== 4. P2MR depth (BIP-360 v0.12.1): single-leaf vs two-leaf output, real verifier ===")
    backup = push(hashlib.sha256(b"hash-based backup key placeholder").digest()) + bytes([0xb3])   # stand-in leaf
    root0 = leaf_hash(leaf_ok)                                  # depth-0 tree: root = the leaf hash
    root1 = branch(leaf_hash(leaf_ok), leaf_hash(backup))       # depth-1 tree: SQIsign leaf + backup leaf
    junk = bytes(200)
    d0_owner = p2mr_spend(root0, [sig_v, leaf_ok, ctrl_p2mr], sighash)
    d0_junk = p2mr_spend(root0, [junk, leaf_ok, ctrl_p2mr], sighash)
    d0_empty = p2mr_spend(root0, [leaf_ok, ctrl_p2mr], sighash)
    c1 = ctrl_p2mr + leaf_hash(backup)
    d1_owner = p2mr_spend(root1, [sig_v, leaf_ok, c1], sighash)
    d1_junk = p2mr_spend(root1, [junk, leaf_ok, c1], sighash)
    d1_att = p2mr_spend(root1, [sig_a, leaf_ok, c1], sighash)
    for lab, r in (("depth 0, owner's signature", d0_owner), ("depth 0, 200 zero bytes as signature", d0_junk),
                   ("depth 0, no signature at all", d0_empty), ("depth 1, owner's signature", d1_owner),
                   ("depth 1, 200 zero bytes as signature", d1_junk), ("depth 1, attacker's signature", d1_att)):
        print(f"  {lab:40s} -> {'ACCEPTED' if r[0] else 'rejected'} ({r[1]})")
    res["p2mr_depth"] = dict(d0_owner=d0_owner[0], d0_junk=d0_junk[0], d0_empty=d0_empty[0],
                             d1_owner=d1_owner[0], d1_junk=d1_junk[0], d1_attacker=d1_att[0])
    res["security"] = dict(paper_owner=ok_v, paper_attacker=ok_a, paper_attacker_with_OP1=ok_a2, fixed_owner=ok1, fixed_attacker=ok2, fixed_tampered=ok3)
    json.dump(res, open(os.path.join(HERE, "btc_results.json"), "w"), indent=1)

if __name__ == "__main__":
    main()
