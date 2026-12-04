#!/usr/bin/env python3
"""SQIsign-BTC v1.4.2: static budget cost and still-unassigned OP_SUCCESSx (Def. 4.1, edge rule (ii)).
Compares the v1.4.1 rule (unit counted, nothing verified) with the v1.4.2 rule (a leaf whose BIP-342 pre-scan
succeeds on an unassigned OP_SUCCESSx is outside the definition: cost 0) on single leaves and on blocks, and
recomputes the weights of the cheapest ways to occupy budget units. Self-contained, no dependencies."""
OP_SQISIGN = 0xd0
# BIP-342 OP_SUCCESSx set, minus 0xd0 which this soft fork assigns
SUCCESS = set([80, 98] + list(range(126, 130)) + list(range(131, 135)) + [137, 138, 141, 142]
              + list(range(149, 154)) + list(range(187, 255))) - {OP_SQISIGN}

def decode(script):
    """Left-to-right opcode decode. Returns (ops, complete). Push data is not opcodes."""
    ops, i = [], 0
    while i < len(script):
        op = script[i]; i += 1
        if 1 <= op <= 75: n = op
        elif op == 0x4c: n = script[i] if i < len(script) else 1 << 30; i += 1
        elif op == 0x4d: n = int.from_bytes(script[i:i+2], 'little') if i + 2 <= len(script) else 1 << 30; i += 2
        elif op == 0x4e: n = int.from_bytes(script[i:i+4], 'little') if i + 4 <= len(script) else 1 << 30; i += 4
        else: n = 0
        if i + n > len(script): return ops, False
        ops.append(op); i += n
    return ops, True

def prescan_success(script):
    """BIP-342 pre-scan: True if an unassigned OP_SUCCESSx is met before any decoding failure."""
    i = 0
    while i < len(script):
        op = script[i]; i += 1
        if op in SUCCESS: return True
        if 1 <= op <= 75: n = op
        elif op == 0x4c: n = script[i] if i < len(script) else 1 << 30; i += 1
        elif op == 0x4d: n = int.from_bytes(script[i:i+2], 'little') if i + 2 <= len(script) else 1 << 30; i += 2
        elif op == 0x4e: n = int.from_bytes(script[i:i+4], 'little') if i + 4 <= len(script) else 1 << 30; i += 4
        else: n = 0
        if i + n > len(script): return False
        i += n
    return False

def cost(script, rule, depth=1):
    """Returns (cost, verifications_required, invalid_reason)."""
    if depth == 0: return 0, 0, None                            # (iii)
    if rule == "v142" and prescan_success(script): return 0, 0, None   # new (ii): outside the definition
    ops, complete = decode(script)
    k = ops.count(OP_SQISIGN)
    if k > 1: return None, None, "(a)"
    if k == 1 and not complete: return None, None, "(i)"
    if k == 0: return 0, 0, None
    if rule == "v141" and prescan_success(script): return 1, 0, None   # old (ii): counted, not verified
    return 1, 1, None                                           # (d): one verified signature required

def cs(n): return 1 if n < 0xfd else 3 if n <= 0xffff else 5
def weight(n_in, n_out, leaf_len, sig_len, ctrl=33):
    """P2MR depth-1 script-path spends: witness = [sig?] leaf control_block (1 + 32 bytes); 34-byte output scripts."""
    base = 4 + cs(n_in) + n_in * 41 + cs(n_out) + n_out * 43 + 4
    items = (1 if sig_len else 0) + 2
    per_in = cs(items) + (cs(sig_len) + sig_len if sig_len else 0) + cs(leaf_len) + leaf_len + cs(ctrl) + ctrl
    w = base * 4 + 2 + n_in * per_in
    return w, -(-w // 4)

PK = bytes([0x11] * 83); PUSHPK = bytes([0x4c, 83]) + PK   # Round-3 NIST-I pk: 83 bytes, needs OP_PUSHDATA1
leaves = {
    "<pk> OP_SQISIGN": PUSHPK + bytes([OP_SQISIGN]),
    "<pk> OP_SQISIGN OP_SUCCESS209": PUSHPK + bytes([OP_SQISIGN, 0xd1]),
    "OP_SUCCESS209 OP_SQISIGN (2 bytes)": bytes([0xd1, OP_SQISIGN]),
    "OP_SUCCESS209 OP_SQISIGN OP_SQISIGN": bytes([0xd1, OP_SQISIGN, OP_SQISIGN]),
    "OP_SUCCESS209 + truncated push + OP_SQISIGN": bytes([0xd1, 0x4c, 0xff, OP_SQISIGN]),
    "<pk> OP_SQISIGN + truncated push": PUSHPK + bytes([OP_SQISIGN, 0x4c, 0xff]),
    "OP_0 OP_IF OP_SQISIGN OP_ENDIF OP_1": bytes([0x00, 0x63, OP_SQISIGN, 0x68, 0x51]),
    "<208-byte push> OP_DROP OP_1": bytes([0x4c, 0xd0]) + bytes(208) + bytes([0x75, 0x51]),
}
print("== single leaves: (cost, verifications required, invalid by)")
for name, s in leaves.items():
    print(f"  {name:45s} v1.4.1 {str(cost(s,'v141')):18s} v1.4.2 {cost(s,'v142')}")

print("== blocks (Q = 500): 500 real spends + 1 extra leaf")
for name in ["<pk> OP_SQISIGN OP_SUCCESS209", "OP_SUCCESS209 OP_SQISIGN (2 bytes)"]:
    for base in (499, 500):
        for rule in ("v141", "v142"):
            tot = base + cost(leaves[name], rule)[0]
            print(f"  {base} + 1 [{name}] {rule}: units {tot} -> {'A' if tot <= 500 else 'R'}")

print("== weights")
SIG = 200   # Round-3 NIST-I signature
print("  real depth-1 spend, 1-in/1-out:           ", weight(1, 1, 86, SIG))
print("  2-byte OP_SUCCESS leaf, 1-in/1-out:       ", weight(1, 1, 2, 0))
print("  5-byte unexecuted-branch leaf, 1-in/1-out:", weight(1, 1, 5, 0))
print("  500 real spends, 1 tx 500-in/1-out:       ", weight(500, 1, 86, SIG))
print("  500 2-byte OP_SUCCESS leaves, 500-in/1-out:", weight(500, 1, 2, 0))
print("  500 5-byte leaves, 500-in/1-out:          ", weight(500, 1, 5, 0))
