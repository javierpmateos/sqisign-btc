#!/usr/bin/env python3
"""
SQIsign-BTC field test: BIP32-style PUBLIC (non-hardened) derivation on real SQIsign Round 3, end to end.

Roles:
  cold signer   : holds the account secret key (xprv = sk, chain code)
  watch-only    : holds ONLY xpub = (parent pk, chain code); derives child pks and P2MR-style addresses using
                  verification code alone (child pk = E_pk / <P + [tweak]Q>, the verifier's challenge map)
  full node     : unmodified SQIsign verifier behind a minimal tapscript evaluator (<pk> OP_SQISIGN, CHECKSIG semantics)

Derivation (mirrors BIP32 CKDpub):  I = HMAC-SHA512(chain_code, pk || ser32(i));  tweak = I[:16];  cc_child = I[32:]
Usage: python3 hd_wallet_demo.py [n_addresses]      (needs ./hdtest, see build_hd.sh)
"""
import hashlib, hmac, os, subprocess, sys, json

HERE = os.path.dirname(os.path.abspath(__file__))
FT = os.path.join(HERE, "hdtest")
OP_SQISIGN = 0xd0          # paper v1.1: OP_SUCCESS208 (0xbb is assigned to OP_CHECKCONTRACTVERIFY by BIP-443)

def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()

def cs(n):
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

def sqi_verify(pk, sig, msg):
    out = subprocess.run([FT, "verify", pk.hex(), sig.hex(), msg.hex()], capture_output=True, text=True).stdout
    return out.strip() == "1"

def tx_weight(witness_items, spk_len=34):
    base = 4 + 1 + 36 + 1 + 4 + 1 + 8 + 1 + spk_len + 4
    wit = 2 + len(cs(len(witness_items))) + sum(len(cs(len(i))) + len(i) for i in witness_items)
    w = base * 4 + wit
    return base, wit, w, -(-w // 4), 4_000_000 // w

def run_tapscript(script, stack, sighash_msg):
    """Only what <pk> OP_SQISIGN needs: pushes and OP_SQISIGN (pops pk, sig; pushes 1 or empty). BIP-342 end rule."""
    st = list(stack); i = 0
    while i < len(script):
        op = script[i]; i += 1
        if 1 <= op <= 75: st.append(script[i:i+op]); i += op; continue
        if op == 0x4c: n = script[i]; st.append(script[i+1:i+1+n]); i += 1 + n; continue
        if op == OP_SQISIGN:
            if len(st) < 2: return False, "stack underflow"
            pk = st.pop(); sig = st.pop()
            st.append(b'\x01' if (len(pk) == 83 and sqi_verify(pk, sig, sighash_msg)) else b'')
            continue
        return False, f"unsupported op {op:#x}"
    return (len(st) == 1 and any(st[0])), f"final stack depth {len(st)}"

def ft(*args):
    out = subprocess.run([FT, *args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"fieldtest {args[0]} failed")
    return dict(l.split("=", 1) for l in out.stdout.split())

def ckd_tweak(chain_code, pk, i):
    I = hmac.new(chain_code, pk + i.to_bytes(4, "big"), hashlib.sha512).digest()
    return I[:16], I[32:]

def ckd_pub(xpub, i):                       # watch-only: needs no secret
    pk, cc = xpub
    tweak, cc_child = ckd_tweak(cc, pk, i)
    return (bytes.fromhex(ft("derivepk", pk.hex(), tweak.hex())["pk"]), cc_child)

def ckd_priv(xprv, i):                      # signer: parent sk + same tweak
    sk, pk, cc = xprv
    tweak, cc_child = ckd_tweak(cc, pk, i)
    d = ft("derivesk", sk.hex(), tweak.hex())
    return (bytes.fromhex(d["sk"]), bytes.fromhex(d["pk"]), cc_child)

def branch(a, b):
    return tagged("TapBranch", min(a, b) + max(a, b))

def p2mr_output(child_pk, backup_leaf):
    leaf = push(child_pk) + bytes([OP_SQISIGN])
    root = branch(leaf_hash(leaf), leaf_hash(backup_leaf))
    return leaf, root, bytes([0x52, 0x20]) + root          # OP_2 <32-byte root>

def node_validates(spk, witness, sighash):
    sig, leaf, ctrl = witness
    root = branch(leaf_hash(leaf), ctrl[1:33])               # control block: leaf version || sibling
    if bytes([0x52, 0x20]) + root != spk:
        return False, "merkle root mismatch"
    return run_tapscript(leaf, [sig], sighash)

def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    k = ft("keygen")
    master_sk, master_pk, cc = bytes.fromhex(k["sk"]), bytes.fromhex(k["pk"]), os.urandom(32)
    xprv, xpub = (master_sk, master_pk, cc), (master_pk, cc)
    backup_leaf = push(hashlib.sha256(b"hash-based backup key placeholder").digest()) + bytes([0xb3])  # stand-in leaf

    print("=== 1. Watch-only wallet: addresses from xpub only (two levels: m/0/i) ===")
    ext_pub = ckd_pub(xpub, 0)                               # m/0  (external chain)
    outputs = []
    for i in range(n):
        child_pk, _ = ckd_pub(ext_pub, i)                    # m/0/i
        leaf, root, spk = p2mr_output(child_pk, backup_leaf)
        outputs.append((child_pk, leaf, spk))
        print(f"  m/0/{i}: child pk {child_pk[:6].hex()}..  scriptPubKey {spk.hex()[:24]}..")
    distinct = len({o[0] for o in outputs}) == n
    print(f"  {n} distinct child keys, none equal to the parent: {distinct and all(o[0] != master_pk for o in outputs)}")

    print("\n=== 2. Cold signer derives the matching secret keys and spends ===")
    ext_prv = ckd_priv(xprv, 0)
    assert ext_prv[1] == ext_pub[0], "level-1 public and secret routes disagree"
    res = dict(agree=0, spend_ok=0, parent_sig_rejected=0, sibling_sig_rejected=0, n=n)
    sibling_prv = None
    for i in range(n):
        child_pk, leaf, spk = outputs[i]
        csk, cpk, _ = ckd_priv(ext_prv, i)
        res["agree"] += cpk == child_pk
        sighash = hashlib.sha256(b"spend of m/0/%d" % i + spk).digest()
        sig = bytes.fromhex(ft("signsk", csk.hex(), sighash.hex())["sig"])
        ctrl = bytes([0xc1]) + leaf_hash(backup_leaf)
        ok, why = node_validates(spk, (sig, leaf, ctrl), sighash)
        res["spend_ok"] += ok
        bad = bytes.fromhex(ft("signsk", master_sk.hex(), sighash.hex())["sig"])          # parent key signs: must fail
        res["parent_sig_rejected"] += not node_validates(spk, (bad, leaf, ctrl), sighash)[0]
        if sibling_prv is not None:
            bad = bytes.fromhex(ft("signsk", sibling_prv.hex(), sighash.hex())["sig"])    # sibling key signs: must fail
            res["sibling_sig_rejected"] += not node_validates(spk, (bad, leaf, ctrl), sighash)[0]
        sibling_prv = csk
        if i == 0:
            b, w, wu, vb, tpb = tx_weight([sig, leaf, ctrl])
            res["weight"] = dict(wit=w, wu=wu, vb=vb)
    print(f"  signer's child pk == watch-only child pk:        {res['agree']}/{n}")
    print(f"  spends accepted by the node (unmodified verify): {res['spend_ok']}/{n}")
    print(f"  signature by the PARENT key rejected:            {res['parent_sig_rejected']}/{n}")
    print(f"  signature by a SIBLING key rejected:             {res['sibling_sig_rejected']}/{n-1}")
    print(f"  spend weight (P2MR, one backup sibling):         {res['weight']['wu']} wu / {res['weight']['vb']} vB  (same as a non-derived key)")
    json.dump(res, open(os.path.join(HERE, "hd_wallet_results.json"), "w"), indent=1)
    ok = res["agree"] == n and res["spend_ok"] == n and res["parent_sig_rejected"] == n and res["sibling_sig_rejected"] == n - 1
    print("\nRESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
