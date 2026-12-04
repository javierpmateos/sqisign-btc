# SQIsign-BTC — public (non-hardened) key derivation on SQIsign Round 3

Standalone kit, 2026-11-14. Independent of the other field-test patches: it only needs the official
`the-sqisign` at tag `nist-v3` (commit `6d017708db403bf83977fa70770fc4f7f9e9ff21`).

**What it shows.** `child_pk = E_pk / <P + [tweak]Q>` is the map every SQIsign verifier already computes for
the challenge. Used with a tweak from an xpub-style chain code, it derives child public keys from the parent
public key alone; the signer derives the matching secret key from the ideal it already computes when signing.
Derived keys are ordinary SQIsign keys: sign/verify are untouched.

## Reproduce

```sh
git clone --depth 1 --branch nist-v3 https://github.com/SQISign/the-sqisign.git
python3 hdkit/apply_hd.py the-sqisign              # appends 92 lines to verify.c and sign.c, idempotent
cmake -S the-sqisign -B the-sqisign/build-rel -DSQISIGN_BUILD_TYPE=broadwell -DCMAKE_BUILD_TYPE=Release
cmake --build the-sqisign/build-rel -j
(cd the-sqisign/build-rel && ctest -R p324_3 -E ct)   # 13/13, official KATs included
cd hdkit && S=../the-sqisign sh build_hd.sh         # no OpenSSL needed
./hdtest hd 300                                     # statistical test + depth-5 chain
python3 hd_wallet_demo.py 10                        # xpub -> addresses -> spends, end to end
```

If the tree already has other field-test patches applied, `apply_hd.py` still works: it only appends.

## Files

| file | what |
|---|---|
| `apply_hd.py` | appends `sqisign_fieldtest_derive_child_pk` (verify.c, 26 lines) and `..._derive_child_sk` (sign.c, 66 lines) |
| `hdtest.c`, `build_hd.sh` | standalone harness: `hd N`, `keygen`, `derivepk`, `derivesk`, `signsk`, `verify` |
| `hd_wallet_demo.py` | BIP32-style CKDpub/CKDpriv with HMAC-SHA512 chain codes, P2MR-style outputs, tapscript evaluator |
| `hd.txt` | n=300 on the instrumented tree; `hd_clean.txt` n=200 on a clean clone with only this kit applied |
| `hd_wallet.txt`, `hd_wallet_clean.txt` | end-to-end runs (8 and 10 addresses) |
| `ctest_wsl.txt`, `hd_wsl.txt`, `hd_wallet_wsl.txt`, `hd_wallet_results_wsl.json` | repetition on a second machine (AMD Ryzen 7 7435HS, WSL2, 2026-11-27) with the other field-test patches also applied: 13/13 tests, 300/300 on every property, depth 5/5, 10/10 spends. Absolute times are not comparable with the VM |
| `baseline.txt` | same-session SQIsign vs BIP-340 verification (native libsecp256k1 and coincurve) |
| `paper-additions.tex` | ready-to-paste blocks A–F for the paper |

## Results (2-vCPU Intel Xeon AVX-512 VM, one core)

| property | n=300 | clean clone, n=200 |
|---|---|---|
| public and secret routes give the same 83-byte child pk | 300/300 | 200/200 |
| child signature verifies under the publicly derived pk (unmodified verifier) | 300/300 | 200/200 |
| rejected under parent / under sibling | 300/300, 300/300 | 200/200, 200/200 |
| depth-5 chain | 5/5 | 5/5 |
| public derive, median | 0.709 ms | 0.706 ms |
| secret derive, median | 8.71 ms | 8.65 ms |
| sign with derived key / verify under derived key | 26.1 ms / — | 25.9 ms / 3.17 ms |

Baselines, same session: SQIsign verify 3.17 ms; BIP-340 verify 29.4 µs (libsecp256k1 default build) and
25.5 µs (coincurve) → one SQIsign verification = 108–124 Schnorr verifications.

## Caveats

- This is the 128-bit challenge walk reused as is. It has no security proof here. Use the construction and
  proofs of Basso et al., ePrint 2026/1169, for anything beyond an experiment.
- Child secret key + xpub ⇒ parent secret key (same as BIP32 non-hardened).
- Linking a child to a *known* parent curve is a ~2^64 meet-in-the-middle; never put the parent key on chain.
- The idea is not new: conduition (March 2026) described it for BIP32; this kit is an implementation and
  measurement on the Round-3 reference code.
