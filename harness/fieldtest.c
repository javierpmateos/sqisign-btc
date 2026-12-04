// SQIsign-BTC field tests on the real SQIsign Round-3 implementation (the-sqisign @ nist-v3, p324_3 = NIST-I).
// Modes:
//   bench N          : keygen/sign/verify timing (random seeds), commit share of signing
//   dmdc N           : DMDC determinism, verification, multi-device, key/msg separation
//   reuse            : what happens when a commitment seed is reused across two messages (CPP double-use bug model)
//   fuzz N           : bit-flip / truncation / extension / cross-key / wrong-message verify tests
//   negs N           : reproduce the reported S -> -S equivalence on Canon-fixed signatures (no search)
//   reject N         : verifier rejection cost by failure location vs. a valid verification
//   rejw N           : worst-case rejection: valid / wrong message / other key / altered challenge (interleaved)
//   vprof N          : per-stage profile of valid verification + measured rejection stage (needs verify-profile.patch)
//   vserve           : read "pkhex sighex msghex" lines on stdin, answer 1/0 per line (block_budget_sim.py)
//   dump             : write one pk/sig/msg to stdout as hex (for the Bitcoin witness serializer)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <x86intrin.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <sig.h>
#include <api.h>

#define PK CRYPTO_PUBLICKEYBYTES
#define SK CRYPTO_SECRETKEYBYTES
#define SG CRYPTO_BYTES
#define SEEDB 48
#define CHL_OFF (SG - 2 - 16)   // E_aux.A(82) | M_chl(4x25) | chl(16) | hint_aux | hint_chl

extern void sqisign_fieldtest_set_next_seed(const unsigned char seed[SEEDB]);
extern uint64_t sqisign_fieldtest_commit_cycles, sqisign_fieldtest_total_cycles;
extern unsigned char sqisign_fieldtest_last_Ecom[];
#define ECOM_BYTES 82

static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static void stats(const char *name, double *v, int n, const char *unit) {
    qsort(v, n, sizeof(double), cmpd);
    printf("%-26s median %9.3f %s  IQR [%8.3f, %8.3f]  min %8.3f  max %8.3f  (n=%d)\n", name, v[n / 2], unit, v[n / 4], v[(3 * n) / 4], v[0], v[n - 1], n);
}

// ---- DMDC as specified in the paper (Def. 5.1; Def. 6.1 in v0.9), adapted to Round 3's real input: a 48-byte signing seed ----
// mat  = HMAC-SHA256(sk_seed, dom || pk || m)
// seed = HKDF-SHA256(ikm=mat, info="sqisign-sign-seed", L=48)    -> fed to SQIsign.Sign as its root seed
// (the paper's "j(E_com) = HKDF(...)" cannot be implemented: a hash output is not a supersingular curve; what can be
//  derived is the seed of the commitment sampler, which then produces E_com.)
static const char DOM[] = "sqisign-btc-v09/dmdc/commit/v1";
static void dmdc_seed(unsigned char out[SEEDB], const unsigned char sk_seed[32], const unsigned char *pk,
                      const unsigned char *m, size_t ml, const unsigned char *extra, size_t el) {
    unsigned char buf[sizeof(DOM) + PK + 4096 + 64], mat[32];
    size_t o = 0;
    memcpy(buf + o, DOM, sizeof(DOM) - 1); o += sizeof(DOM) - 1;
    memcpy(buf + o, pk, PK); o += PK;
    memcpy(buf + o, m, ml); o += ml;
    if (extra) { memcpy(buf + o, extra, el); o += el; }   // hedged variant: fresh randomness appended
    unsigned int ml2 = 32;
    HMAC(EVP_sha256(), sk_seed, 32, buf, o, mat, &ml2);
    EVP_PKEY_CTX *k = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    EVP_PKEY_derive_init(k); EVP_PKEY_CTX_set_hkdf_md(k, EVP_sha256());
    EVP_PKEY_CTX_set1_hkdf_key(k, mat, 32);
    EVP_PKEY_CTX_add1_hkdf_info(k, (const unsigned char *)"sqisign-sign-seed", 17);
    size_t L = SEEDB; EVP_PKEY_derive(k, out, &L); EVP_PKEY_CTX_free(k);
}

static int sign_with_seed(unsigned char *sig, const unsigned char *m, size_t ml, const unsigned char *sk, const unsigned char *seed) {
    unsigned long long sl = 0;
    if (seed) sqisign_fieldtest_set_next_seed(seed);
    return sqisign_sign_signature(sig, &sl, m, ml, sk);
}
static int verify(const unsigned char *sig, size_t sl, const unsigned char *m, size_t ml, const unsigned char *pk) {
    return sqisign_verify(sig, sl, m, ml, pk) == 0;
}
static void hex(const unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }

static int mode_bench(int n) {
    unsigned char pk[PK], sk[SK], sig[SG], msg[32];
    double *kg = malloc(n * sizeof(double)), *sg = malloc(n * sizeof(double)), *vf = malloc(n * sizeof(double));
    double *com = malloc(n * sizeof(double)), *cyc_s = malloc(n * sizeof(double)), *cyc_v = malloc(n * sizeof(double));
    int fails = 0;
    for (int i = 0; i < 3; i++) { sqisign_keypair(pk, sk); RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL); verify(sig, SG, msg, 32, pk); } // warmup
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32);
        double t0 = now_ms(); if (sqisign_keypair(pk, sk)) fails++; kg[i] = now_ms() - t0;
        t0 = now_ms(); if (sign_with_seed(sig, msg, 32, sk, NULL)) fails++; sg[i] = now_ms() - t0;
        cyc_s[i] = sqisign_fieldtest_total_cycles / 1e6;
        com[i] = 100.0 * sqisign_fieldtest_commit_cycles / (double)sqisign_fieldtest_total_cycles;
        uint64_t c0 = __rdtsc(); t0 = now_ms(); if (!verify(sig, SG, msg, 32, pk)) fails++; vf[i] = now_ms() - t0; cyc_v[i] = (__rdtsc() - c0) / 1e6;
    }
    printf("sizes: pk=%d B  sk=%d B  sig=%d B\n", PK, SK, SG);
    stats("keygen", kg, n, "ms"); stats("sign", sg, n, "ms"); stats("verify", vf, n, "ms");
    stats("sign (TSC Mcyc)", cyc_s, n, "Mc"); stats("verify (TSC Mcyc)", cyc_v, n, "Mc");
    stats("commit share of sign", com, n, "% ");
    printf("failures: %d\n", fails);
    return fails != 0;
}

static int mode_dmdc(int n) {
    unsigned char pk[PK], sk[SK], s1[SG], s2[SG], s3[SG], seed[SEEDB], sk_seed[32], sk_seed2[32], msg[64];
    unsigned char e1[ECOM_BYTES], e2[ECOM_BYTES];
    RAND_bytes(sk_seed, 32); RAND_bytes(sk_seed2, 32);
    sqisign_keypair(pk, sk);
    int det_ok = 0, ver_ok = 0, ecom_same = 0, diffmsg_diffsig = 0, diffmsg_diffecom = 0, rnd_diff = 0, hedged_ok = 0, hedged_diff = 0, keysep = 0;
    double t_dmdc = 0, t_rand = 0;
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 64);
        // device A and device B: same sk_seed, no shared state
        dmdc_seed(seed, sk_seed, pk, msg, 64, NULL, 0);
        double t0 = now_ms(); sign_with_seed(s1, msg, 64, sk, seed); t_dmdc += now_ms() - t0; memcpy(e1, sqisign_fieldtest_last_Ecom, ECOM_BYTES);
        dmdc_seed(seed, sk_seed, pk, msg, 64, NULL, 0);
        sign_with_seed(s2, msg, 64, sk, seed); memcpy(e2, sqisign_fieldtest_last_Ecom, ECOM_BYTES);
        det_ok += memcmp(s1, s2, SG) == 0; ecom_same += memcmp(e1, e2, ECOM_BYTES) == 0;
        ver_ok += verify(s1, SG, msg, 64, pk);
        // different message -> different commitment and signature
        msg[0] ^= 1; dmdc_seed(seed, sk_seed, pk, msg, 64, NULL, 0); sign_with_seed(s3, msg, 64, sk, seed);
        diffmsg_diffsig += memcmp(s1, s3, SG) != 0; diffmsg_diffecom += memcmp(e1, sqisign_fieldtest_last_Ecom, ECOM_BYTES) != 0; msg[0] ^= 1;
        // different sk_seed, same msg -> different commitment
        dmdc_seed(seed, sk_seed2, pk, msg, 64, NULL, 0); sign_with_seed(s3, msg, 64, sk, seed);
        keysep += memcmp(e1, sqisign_fieldtest_last_Ecom, ECOM_BYTES) != 0;
        // baseline randomized signing of same message
        t0 = now_ms(); sign_with_seed(s3, msg, 64, sk, NULL); t_rand += now_ms() - t0;
        rnd_diff += memcmp(s1, s3, SG) != 0;
        // hedged DMDC: HMAC(sk_seed, dom||pk||m||r), r fresh
        unsigned char r[32]; RAND_bytes(r, 32); dmdc_seed(seed, sk_seed, pk, msg, 64, r, 32); sign_with_seed(s3, msg, 64, sk, seed);
        hedged_ok += verify(s3, SG, msg, 64, pk); hedged_diff += memcmp(s1, s3, SG) != 0;
    }
    printf("DMDC on real SQIsign Round-3 (n=%d messages)\n", n);
    printf("  P1 determinism (two stateless signers, same seed+msg -> identical sig): %d/%d\n", det_ok, n);
    printf("  P1b identical E_com across the two signers:                           %d/%d\n", ecom_same, n);
    printf("  P2 DMDC signatures verify under UNMODIFIED verifier:                  %d/%d\n", ver_ok, n);
    printf("  P3 msg differs by 1 bit -> different sig:                             %d/%d\n", diffmsg_diffsig, n);
    printf("  P3b msg differs by 1 bit -> different E_com:                          %d/%d\n", diffmsg_diffecom, n);
    printf("  P4 different sk_seed, same msg -> different E_com:                    %d/%d\n", keysep, n);
    printf("  P5 randomized baseline differs from DMDC sig:                         %d/%d\n", rnd_diff, n);
    printf("  P6 hedged DMDC verifies:                                              %d/%d\n", hedged_ok, n);
    printf("  P6b hedged DMDC differs from pure DMDC:                               %d/%d\n", hedged_diff, n);
    printf("  mean sign time: DMDC %.2f ms vs randomized %.2f ms\n", t_dmdc / n, t_rand / n);
    return !(det_ok == n && ecom_same == n && ver_ok == n && diffmsg_diffsig == n && diffmsg_diffecom == n && keysep == n && hedged_ok == n);
}

// Model of the failure DMDC/CPP must prevent: the same commitment randomness used for two different messages.
static int mode_reuse(void) {
    unsigned char pk[PK], sk[SK], sa[SG], sb[SG], seed[SEEDB], ea[ECOM_BYTES], eb[ECOM_BYTES];
    unsigned char ma[32] = "pay 1 BTC to alice", mb[32] = "pay 1 BTC to mallory";
    sqisign_keypair(pk, sk); RAND_bytes(seed, SEEDB);
    sign_with_seed(sa, ma, 32, sk, seed); memcpy(ea, sqisign_fieldtest_last_Ecom, ECOM_BYTES);
    sign_with_seed(sb, mb, 32, sk, seed); memcpy(eb, sqisign_fieldtest_last_Ecom, ECOM_BYTES);
    printf("Seed reuse across two different messages (CPP counter-reuse / RBF bug model)\n");
    printf("  same E_com:            %s\n", memcmp(ea, eb, ECOM_BYTES) == 0 ? "YES" : "no");
    printf("  both verify:           %d %d\n", verify(sa, SG, ma, 32, pk), verify(sb, SG, mb, 32, pk));
    printf("  challenges differ:     %s (sig bytes [%d,%d) = chl)\n", memcmp(sa + CHL_OFF, sb + CHL_OFF, 16) ? "YES" : "no", CHL_OFF, CHL_OFF + 16);
    printf("  E_aux identical:       %s (sig bytes [0,82))\n", memcmp(sa, sb, 82) ? "no" : "YES");
    printf("  -> two accepting transcripts with one commitment and two challenges: the Sigma-protocol\n"
           "     special-soundness extractor applies (pk secret recoverable). Extraction itself not implemented here.\n");
    return 0;
}

static int mode_fuzz(int n) {
    unsigned char pk[PK], pk2[PK], sk[SK], sk2[SK], sig[SG], bad[SG + 8], msg[32];
    sqisign_keypair(pk, sk); sqisign_keypair(pk2, sk2);
    long flips = 0, flip_accept = 0, trunc_accept = 0, ext_accept = 0, cross = 0, wrongmsg = 0, zero_acc = 0;
    int *byte_hits = calloc(SG, sizeof(int));
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
        for (int b = 0; b < SG; b++) {      // flip one random bit in every byte position
            memcpy(bad, sig, SG); bad[b] ^= (unsigned char)(1u << (rand() & 7)); flips++;
            if (verify(bad, SG, msg, 32, pk)) { flip_accept++; byte_hits[b]++; }
        }
        trunc_accept += verify(sig, SG - 1, msg, 32, pk);
        memcpy(bad, sig, SG); bad[SG] = 0; ext_accept += verify(bad, SG + 1, msg, 32, pk);
        cross += verify(sig, SG, msg, 32, pk2);
        msg[31] ^= 1; wrongmsg += verify(sig, SG, msg, 32, pk);
        memset(bad, 0, SG); zero_acc += verify(bad, SG, msg, 32, pk);
    }
    printf("Verification fuzz (n=%d signatures)\n", n);
    printf("  single-bit flips tested: %ld, ACCEPTED: %ld\n", flips, flip_accept);
    if (flip_accept) { printf("  accepted flip positions (byte:count):"); for (int b = 0; b < SG; b++) if (byte_hits[b]) printf(" %d:%d", b, byte_hits[b]); printf("\n"); }
    printf("  truncated (199B) accepted: %ld   extended (201B) accepted: %ld\n", trunc_accept, ext_accept);
    printf("  valid sig under other pk accepted: %ld   wrong message accepted: %ld   all-zero sig accepted: %ld\n", cross, wrongmsg, zero_acc);
    return 0;
}

// Exhaustive single-bit flips on the top byte of each matrix entry, and re-verification under the TRUE message only.
static int mode_malleate(int n) {
    unsigned char pk[PK], sk[SK], sig[SG], bad[SG], msg[32];
    int acc[4][8] = {{0}};
    long distinct_valid = 0;
    sqisign_keypair(pk, sk);
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
        for (int e = 0; e < 4; e++) for (int bit = 0; bit < 8; bit++) {
            int pos = 82 + 25 * e + 24;
            memcpy(bad, sig, SG); bad[pos] ^= (unsigned char)(1u << bit);
            if (verify(bad, SG, msg, 32, pk)) { acc[e][bit]++; distinct_valid++; }
        }
    }
    printf("Exhaustive top-byte flips (n=%d sigs; entry e = matrix entry, bit b of its MSB => value bit 192+b)\n", n);
    for (int e = 0; e < 4; e++) { printf("  entry %d (byte %d):", e, 82 + 25 * e + 24); for (int b = 0; b < 8; b++) printf("  b%d=%3d", 192 + b, acc[e][b]); printf("\n"); }
    printf("  distinct alternative signatures that verify for the SAME (pk,msg): %ld over %d originals\n", distinct_valid, n);
    // Also: flip the bit 197 of ALL entries at once (adds 2^197 to each entry)
    long all4 = 0;
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL); memcpy(bad, sig, SG);
        for (int e = 0; e < 4; e++) bad[82 + 25 * e + 24] ^= 0x20;
        all4 += verify(bad, SG, msg, 32, pk);
    }
    printf("  flip value-bit 197 in all four entries simultaneously -> verifies: %ld/%d\n", all4, n);
    return 0;
}

#define TOPB(e) (82 + 25 * (e) + 24)
static int verify_cnt(const unsigned char *s, const unsigned char *m, const unsigned char *pk) { return verify(s, SG, m, 32, pk); }
// Candidate canonical form C(sig): clear value-bit 197 in matrix entries 1..3.
static void canon197(unsigned char *s) { for (int e = 1; e < 4; e++) s[TOPB(e)] &= (unsigned char)~0x20; }

static int mode_canon(int n, int full_scan) {
    unsigned char pk[PK], sk[SK], sig[SG], c[SG], bad[SG], msg[32];
    long set197[4] = {0}, canon_ok = 0, canon_changed = 0, resid = 0, resid_sigs = 0;
    long scan_acc = 0, scan_total = 0, scan_acc_canon = 0; int scan_hits[SG * 8] = {0};
    sqisign_keypair(pk, sk);
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
        for (int e = 0; e < 4; e++) set197[e] += (sig[TOPB(e)] >> 5) & 1;
        memcpy(c, sig, SG); canon197(c);
        canon_changed += memcmp(c, sig, SG) != 0;
        canon_ok += verify_cnt(c, msg, pk);
        // residual: from the canonical form, any single-bit flip that verifies AND is itself canonical
        int r = 0;
        int lim = (i < full_scan) ? SG * 8 : 0;           // exhaustive scan of all bits on the first full_scan sigs
        for (int b = 0; b < lim; b++) {
            memcpy(bad, sig, SG); bad[b / 8] ^= (unsigned char)(1u << (b % 8)); scan_total++;
            if (verify_cnt(bad, msg, pk)) { scan_acc++; scan_hits[b]++; }
            memcpy(bad, c, SG); bad[b / 8] ^= (unsigned char)(1u << (b % 8));
            unsigned char cc[SG]; memcpy(cc, bad, SG); canon197(cc);
            if (memcmp(cc, bad, SG) == 0 && verify_cnt(bad, msg, pk)) { scan_acc_canon++; r++; }
        }
        if (lim == 0) {   // cheap residual check: bit 196 of each entry on canonical form
            for (int e = 0; e < 4; e++) { memcpy(bad, c, SG); bad[TOPB(e)] ^= 0x10; if (verify_cnt(bad, msg, pk)) r++; }
        }
        resid += r; resid_sigs += r > 0;
    }
    printf("Canonical-form test, C(sig) = clear value-bit 197 of matrix entries 1..3 (n=%d)\n", n);
    printf("  honest sigs with value-bit 197 set: e0 %ld  e1 %ld  e2 %ld  e3 %ld  (of %d)\n", set197[0], set197[1], set197[2], set197[3], n);
    printf("  C(sig) differs from sig: %ld   C(sig) verifies: %ld/%d\n", canon_changed, canon_ok, n);
    printf("  residual malleability AFTER C(): %ld alternative canonical encodings across %ld/%d sigs\n", resid, resid_sigs, n);
    if (full_scan) {
        printf("  exhaustive 1600-bit scan on %d sigs: %ld/%ld single-bit flips accepted; accepted value-bits:", full_scan, scan_acc, scan_total);
        for (int b = 0; b < SG * 8; b++) if (scan_hits[b]) {
            int byte = b / 8; if (byte >= 82 && byte < 182) printf(" e%d.bit%d:%d", (byte - 82) / 25, ((byte - 82) % 25) * 8 + b % 8, scan_hits[b]);
            else printf(" byte%d.bit%d:%d", byte, b % 8, scan_hits[b]);
        }
        printf("\n  canonical single-bit neighbours of C(sig) that verify: %ld\n", scan_acc_canon);
    }
    return 0;
}

static int mode_vloop(int n) {   // verify one valid signature n times; prints wall time
    unsigned char pk[PK], sk[SK], sig[SG], msg[32];
    sqisign_keypair(pk, sk); RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
    double t0 = now_ms(); int ok = 0;
    for (int i = 0; i < n; i++) ok += verify(sig, SG, msg, 32, pk);
    printf("vloop n=%d ok=%d wall=%.1f ms per=%.3f ms\n", n, ok, now_ms() - t0, (now_ms() - t0) / n);
    return 0;
}

// ---- Canon (Def. 7.4 of the paper; byte-for-byte port of canon.py) ----
// entries: 25-byte little-endian at 82+25e; e0=m00 (a), e1=m01 (c), e2=m10 (b), e3=m11 (d). 197 bits = 24 bytes + 5 bits.
#define ENT(s, e) ((s) + 82 + 25 * (e))
static void canon_c(unsigned char *s) {
    for (int e = 0; e < 4; e++) ENT(s, e)[24] &= 0x1F;                    // (1) mod 2^197
    unsigned char *u = (ENT(s, 0)[0] & 1) ? ENT(s, 0) : ENT(s, 2);         // (2) first odd entry of column 0
    if (u[24] & 0x10) {                                                    // bit 196 set
        if (ENT(s, 0)[0] & 1) ENT(s, 0)[24] ^= 0x10;                       // + 2^196 mod 2^197 == toggle bit 196
        if (ENT(s, 2)[0] & 1) ENT(s, 2)[24] ^= 0x10;
    }
}
static void neg197(unsigned char *x) {   // x <- -x mod 2^197 (25-byte LE)
    unsigned c = 1;
    for (int i = 0; i < 25; i++) { unsigned v = (unsigned char)~x[i] + c; x[i] = (unsigned char)v; c = v >> 8; }
    x[24] &= 0x1F;
}
// Reproduction of ONE reported equivalence only (S -> -S on Canon-fixed signatures). Not a search.
static int mode_negs(int n) {
    unsigned char pk[PK], sk[SK], sig[SG], c[SG], ns[SG], cc[SG], msg[32];
    long c_ok = 0, ns_diff = 0, ns_canon = 0, ns_ok = 0;
    sqisign_keypair(pk, sk);
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
        memcpy(c, sig, SG); canon_c(c); c_ok += verify(c, SG, msg, 32, pk);
        memcpy(ns, c, SG); neg197(ENT(ns, 1)); neg197(ENT(ns, 3));            // S = [e1]P + [e3]Q  ->  -S
        ns_diff += memcmp(ns, c, SG) != 0;
        memcpy(cc, ns, SG); canon_c(cc); ns_canon += memcmp(cc, ns, SG) == 0;
        ns_ok += verify(ns, SG, msg, 32, pk);
    }
    printf("S -> -S on Canon-fixed signatures (second matrix column negated mod 2^197), n=%d\n", n);
    printf("  Canon(sig) verifies:                 %ld/%d\n", c_ok, n);
    printf("  -S variant differs from Canon(sig):  %ld/%d\n", ns_diff, n);
    printf("  -S variant is itself Canon-fixed:    %ld/%d\n", ns_canon, n);
    printf("  -S variant verifies (official):      %ld/%d\n", ns_ok, n);
    return 0;
}

// ---- Rejection cost: time sqisign_verify() on inputs that are invalid in different places ----
static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static void rand_fp2(unsigned char *a) { RAND_bytes(a, 82); a[40] = 0; a[81] = 0; }   // < 2^320 < p in each half
enum { R_VALID, R_LEN199, R_LEN201, R_MAT, R_PK2, R_PKRND, R_PKOTHER, R_EAUX2, R_EAUXRND, R_EAUXOTHER, R_CHL, R_GARBAGE, R_NC };
static const char *rname[R_NC] = {
    "valid signature (accept)", "length 199 B", "length 201 B", "matrix entry >= 2^198",
    "pk: A = 2 (singular)", "pk: random A coefficient", "pk: another user's valid key",
    "E_aux: A = 2 (singular)", "E_aux: random A coefficient", "E_aux: from another signature",
    "challenge: 1 bit flipped", "garbage passing cheap checks" };
// Build input case k from a fresh valid (sig, pk); returns the pk to use and sets *L. Shared by reject and vprof.
static const unsigned char *make_case(int k, int i, unsigned char *bad, size_t *L, unsigned char *badpk,
                                      const unsigned char *sig, const unsigned char *sig2,
                                      const unsigned char *pk, const unsigned char *pk2) {
    const unsigned char *p = pk; *L = SG;
    memcpy(bad, sig, SG); bad[SG] = 0;
    switch (k) {
    case R_LEN199: *L = SG - 1; break;
    case R_LEN201: *L = SG + 1; break;
    case R_MAT: ENT(bad, 1)[24] |= 0x40; break;                                  // value bit 198
    case R_PK2: memcpy(badpk, pk, PK); memset(badpk, 0, 82); badpk[0] = 2; p = badpk; break;
    case R_PKRND: memcpy(badpk, pk, PK); rand_fp2(badpk); p = badpk; break;
    case R_PKOTHER: p = pk2; break;
    case R_EAUX2: memset(bad, 0, 82); bad[0] = 2; break;
    case R_EAUXRND: rand_fp2(bad); break;
    case R_EAUXOTHER: memcpy(bad, sig2, 82); bad[SG - 2] = sig2[SG - 2]; break;   // A and hint_aux of donor
    case R_CHL: bad[CHL_OFF + (i % 16)] ^= (unsigned char)(1u << (i % 8)); break;
    case R_GARBAGE:                                                               // random, but in-range & normalized matrix
        RAND_bytes(bad, SG); rand_fp2(bad);
        for (int e = 0; e < 4; e++) ENT(bad, e)[24] &= 0x1F;                       // < 2^197 -> passes range + normalization
        ENT(bad, 0)[0] |= 1; break;
    }
    return p;
}

static int mode_reject(int n) {
    unsigned char pk[PK], sk[SK], pk2[PK], sk2[SK], sig[SG], sig2[SG], bad[SG + 1], badpk[PK], msg[32], m2[32];
    double *t[R_NC]; int acc[R_NC] = {0};
    for (int k = 0; k < R_NC; k++) t[k] = malloc(n * sizeof(double));
    sqisign_keypair(pk, sk); sqisign_keypair(pk2, sk2);
    for (int i = 0; i < 5; i++) { RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL); verify(sig, SG, msg, 32, pk); }  // warm-up
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
        RAND_bytes(m2, 32);  sign_with_seed(sig2, m2, 32, sk, NULL);       // donor signature (same key, other message)
        int ord[R_NC]; for (int k = 0; k < R_NC; k++) ord[k] = k;              // random case order per iteration
        for (int k = R_NC - 1; k > 0; k--) { int j = rand() % (k + 1), x = ord[k]; ord[k] = ord[j]; ord[j] = x; }
        for (int kk = 0; kk < R_NC; kk++) {
            int k = ord[kk];
            size_t L; const unsigned char *p = make_case(k, i, bad, &L, badpk, sig, sig2, pk, pk2);
            double t0 = now_us(); int r = sqisign_verify(bad, L, msg, 32, p) == 0; t[k][i] = now_us() - t0;
            acc[k] += r;
        }
    }
    printf("Rejection cost of sqisign_verify() by failure location (n=%d per case, cases interleaved in random order, times in us)\n", n);
    for (int k = 0; k < R_NC; k++) {
        char lab[64]; snprintf(lab, sizeof lab, "%s", rname[k]);
        qsort(t[k], n, sizeof(double), cmpd);
        printf("  %-32s median %10.3f  IQR [%10.3f, %10.3f]  min %10.3f  max %10.3f  accepted %d/%d\n",
               lab, t[k][n / 2], t[k][n / 4], t[k][(3 * n) / 4], t[k][0], t[k][n - 1], acc[k], n);
    }
    return 0;
}

// ---- Worst-case rejection: well-formed inputs built from a VALID signature, interleaved in one process ----
// valid | same sig, message with 1 bit flipped | same sig under another user's valid key | 1 challenge byte altered.
// The wrong-message case can only fail at the final hash comparison (stage 6), so it pays a whole verification.
enum { W_VALID, W_MSG, W_KEY, W_CHL, W_NC };
extern int sqisign_fieldtest_vprof_last;     // from verify-profile.patch: stage at which protocols_verify() returned
static const char *wname[W_NC] = { "valid signature (accept)", "valid sig, message 1 bit flipped",
                                   "valid sig, another user's key", "valid sig, challenge byte altered" };
static int mode_rejw(int n) {
    unsigned char pk[PK], sk[SK], pk2[PK], sk2[SK], sig[SG], bad[SG], msg[32], m2[32];
    double *t[W_NC], *ratio[W_NC]; int acc[W_NC] = {0}, stage[W_NC][7] = {{0}};
    for (int k = 0; k < W_NC; k++) { t[k] = malloc(n * sizeof(double)); ratio[k] = malloc(n * sizeof(double)); }
    sqisign_keypair(pk, sk); sqisign_keypair(pk2, sk2);
    for (int i = 0; i < 5; i++) { RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL); verify(sig, SG, msg, 32, pk); }  // warm-up
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
        int ord[W_NC]; for (int k = 0; k < W_NC; k++) ord[k] = k;
        for (int k = W_NC - 1; k > 0; k--) { int j = rand() % (k + 1), x = ord[k]; ord[k] = ord[j]; ord[j] = x; }
        double ti[W_NC];
        for (int kk = 0; kk < W_NC; kk++) {
            int k = ord[kk]; const unsigned char *p = pk, *m = msg;
            memcpy(bad, sig, SG); memcpy(m2, msg, 32);
            if (k == W_MSG) { m2[i % 32] ^= (unsigned char)(1u << (i % 8)); m = m2; }
            if (k == W_KEY) p = pk2;
            if (k == W_CHL) bad[CHL_OFF + (i % 16)] ^= (unsigned char)(1u << (i % 8));
            sqisign_fieldtest_vprof_last = 0;
            double t0 = now_us(); int r = sqisign_verify(bad, SG, m, 32, p) == 0; ti[k] = now_us() - t0;
            acc[k] += r; stage[k][sqisign_fieldtest_vprof_last]++;
        }
        for (int k = 0; k < W_NC; k++) { t[k][i] = ti[k]; ratio[k][i] = ti[k] / ti[W_VALID]; }
    }
    printf("Worst-case rejection (rejw): n=%d per case, 4 cases interleaved in random order in one process, times in us\n", n);
    qsort(t[W_VALID], n, sizeof(double), cmpd);
    double v = t[W_VALID][n / 2];
    for (int k = 0; k < W_NC; k++) {
        if (k) qsort(t[k], n, sizeof(double), cmpd);
        qsort(ratio[k], n, sizeof(double), cmpd);
        printf("  %-34s median %10.3f  IQR [%10.3f, %10.3f]  accepted %d/%d  median/valid-median %.3f  "
               "per-iteration ratio median %.3f IQR [%.3f, %.3f]\n", wname[k], t[k][n / 2], t[k][n / 4], t[k][(3 * n) / 4],
               acc[k], n, t[k][n / 2] / v, ratio[k][n / 2], ratio[k][n / 4], ratio[k][(3 * n) / 4]);
    }
    printf("Last stage entered (verify-profile.patch; 6 = final hash comparison; for 'valid' it is the accepting stage)\n");
    for (int k = 0; k < W_NC; k++) {
        printf("  %-34s", wname[k]);
        for (int s2 = 0; s2 <= 6; s2++) if (stage[k][s2]) printf("  stage %d: %d/%d", s2, stage[k][s2], n);
        printf("\n");
    }
    return 0;
}

// ---- Verify profile (needs verify-profile.patch): per-stage cycles of valid verification + measured rejection stage ----
extern uint64_t sqisign_fieldtest_vprof_t[7];
extern int sqisign_fieldtest_vprof_last;
static const char *stname[7] = { "API length check (sqisign_verify)", "1 matrix range/normalization", "2 pk + E_aux curve checks",
    "3 challenge isogeny", "4 canonical bases + matrix", "5 2D isogeny chain", "6 hash + challenge compare" };
static double tsc_mhz(void) {   // calibrate TSC against CLOCK_MONOTONIC over ~200 ms
    double t0 = now_us(); uint64_t c0 = __rdtsc(); while (now_us() - t0 < 200000) ; return (__rdtsc() - c0) / (now_us() - t0);
}
static int mode_vprof(int n) {
    unsigned char pk[PK], sk[SK], pk2[PK], sk2[SK], sig[SG], sig2[SG], bad[SG + 1], badpk[PK], msg[32], m2[32];
    double mhz = tsc_mhz();
    double *st[7], *sh[7]; for (int k = 0; k < 7; k++) { st[k] = malloc(n * sizeof(double)); sh[k] = malloc(n * sizeof(double)); }
    int fail[R_NC][7] = {{0}};
    double *fst[R_NC]; int nf[R_NC] = {0}; for (int k = 0; k < R_NC; k++) fst[k] = malloc(n * sizeof(double));
    sqisign_keypair(pk, sk); sqisign_keypair(pk2, sk2);
    for (int i = 0; i < 5; i++) { RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL); verify(sig, SG, msg, 32, pk); }
    int bad_runs = 0;
    for (int i = 0; i < n; i++) {
        RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
        RAND_bytes(m2, 32);  sign_with_seed(sig2, m2, 32, sk, NULL);
        int ord[R_NC]; for (int k = 0; k < R_NC; k++) ord[k] = k;
        for (int k = R_NC - 1; k > 0; k--) { int j = rand() % (k + 1), x = ord[k]; ord[k] = ord[j]; ord[j] = x; }
        for (int kk = 0; kk < R_NC; kk++) {
            int k = ord[kk]; size_t L;
            const unsigned char *p = make_case(k, i, bad, &L, badpk, sig, sig2, pk, pk2);
            sqisign_fieldtest_vprof_last = 0;                                // stays 0 if rejected before protocols_verify()
            int ok = sqisign_verify(bad, L, msg, 32, p) == 0;
            if (k == R_VALID) {
                if (!ok || sqisign_fieldtest_vprof_last != 6) { bad_runs++; continue; }
                double tot = (double)(sqisign_fieldtest_vprof_t[6] - sqisign_fieldtest_vprof_t[0]);
                for (int s2 = 1; s2 <= 6; s2++) {
                    double c = (double)(sqisign_fieldtest_vprof_t[s2] - sqisign_fieldtest_vprof_t[s2 - 1]);
                    st[s2][i] = c / mhz; sh[s2][i] = 100.0 * c / tot;
                }
                st[0][i] = tot / mhz;
            } else {
                int ls = ok ? 6 : sqisign_fieldtest_vprof_last; fail[k][ls]++;
                if (ls >= 1) fst[k][nf[k]++] = (double)(sqisign_fieldtest_vprof_t[ls] - sqisign_fieldtest_vprof_t[ls - 1]) / mhz;
            }
        }
    }
    printf("Verify profile (verify-profile.patch), n=%d valid verifications, TSC %.1f MHz (calibrated), times in us\n", n, mhz);
    if (bad_runs) printf("  WARNING: %d valid runs not fully profiled\n", bad_runs);
    for (int s2 = 1; s2 <= 6; s2++) {
        qsort(st[s2], n, sizeof(double), cmpd); qsort(sh[s2], n, sizeof(double), cmpd);
        printf("  %-30s median %9.2f  IQR [%9.2f, %9.2f]   share median %5.1f%%  IQR [%5.1f, %5.1f]\n", stname[s2],
               st[s2][n / 2], st[s2][n / 4], st[s2][3 * n / 4], sh[s2][n / 2], sh[s2][n / 4], sh[s2][3 * n / 4]);
    }
    qsort(st[0], n, sizeof(double), cmpd);
    printf("  %-30s median %9.2f  IQR [%9.2f, %9.2f]\n", "total (stage 1 start .. 6 end)", st[0][n / 2], st[0][n / 4], st[0][3 * n / 4]);
    printf("Measured rejection stage per invalid case (n=%d each; stage 0 = rejected by sqisign_verify() before protocols_verify())\n", n);
    for (int k = 1; k < R_NC; k++) {
        printf("  %-32s", rname[k]);
        for (int s2 = 0; s2 <= 6; s2++) if (fail[k][s2]) printf("  stage %d: %d/%d", s2, fail[k][s2], n);
        if (nf[k]) { qsort(fst[k], nf[k], sizeof(double), cmpd);
            printf("   time in failing stage median %9.2f us IQR [%9.2f, %9.2f]", fst[k][nf[k] / 2], fst[k][nf[k] / 4], fst[k][3 * nf[k] / 4]); }
        printf("\n");
    }
    return 0;
}

static int mode_dump(void) {
    unsigned char pk[PK], sk[SK], sig[SG], msg[32];
    sqisign_keypair(pk, sk); RAND_bytes(msg, 32); sign_with_seed(sig, msg, 32, sk, NULL);
    printf("pk="); hex(pk, PK); printf("\nsig="); hex(sig, SG); printf("\nmsg="); hex(msg, 32); printf("\nok=%d\n", verify(sig, SG, msg, 32, pk));
    return 0;
}

static int unhex(unsigned char *out, const char *h, size_t max) {
    size_t n = strlen(h) / 2; if (n > max) return -1;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); out[i] = (unsigned char)v; }
    return (int)n;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s bench|dmdc|reuse|fuzz|dump [n] | signmsg <msghex> | verify <pkhex> <sighex> <msghex>\n", argv[0]); return 2; }
    if (!strcmp(argv[1], "signmsg") && argc == 3) {          // fresh keypair, sign given message
        unsigned char pk[PK], sk[SK], sig[SG], m[4096]; int ml = unhex(m, argv[2], sizeof m);
        sqisign_keypair(pk, sk); sign_with_seed(sig, m, ml, sk, NULL);
        printf("pk="); hex(pk, PK); printf("\nsig="); hex(sig, SG); printf("\n"); return 0;
    }
    if (!strcmp(argv[1], "vserve")) {                       // line-oriented verifier: "<pkhex> <sighex> <msghex>" -> 1/0
        static char line[16384]; unsigned char pk[PK], sig[SG + 64], m[4096];
        while (fgets(line, sizeof line, stdin)) {
            char *a = strtok(line, " \n"), *b = strtok(NULL, " \n"), *c = strtok(NULL, " \n");
            if (!a || !b) { printf("0\n"); fflush(stdout); continue; }
            int pl = unhex(pk, a, PK), sl = unhex(sig, b, sizeof sig), ml = c ? unhex(m, c, sizeof m) : 0;
            printf("%d\n", pl == PK && sl >= 0 && ml >= 0 && verify(sig, sl, m, ml, pk)); fflush(stdout);
        }
        return 0;
    }
    if (!strcmp(argv[1], "verify") && argc == 5) {
        unsigned char pk[PK], sig[SG + 64], m[4096];
        int pl = unhex(pk, argv[2], PK), sl = unhex(sig, argv[3], sizeof sig), ml = unhex(m, argv[4], sizeof m);
        if (pl != PK) { printf("0\n"); return 0; }
        printf("%d\n", verify(sig, sl, m, ml, pk)); return 0;
    }
    int n = argc > 2 ? atoi(argv[2]) : 50;
    srand((unsigned)time(NULL));
    if (!strcmp(argv[1], "bench")) return mode_bench(n);
    if (!strcmp(argv[1], "dmdc")) return mode_dmdc(n);
    if (!strcmp(argv[1], "reuse")) return mode_reuse();
    if (!strcmp(argv[1], "fuzz")) return mode_fuzz(n);
    if (!strcmp(argv[1], "dump")) return mode_dump();
    if (!strcmp(argv[1], "vloop")) return mode_vloop(n);
    if (!strcmp(argv[1], "malleate")) return mode_malleate(n);
    if (!strcmp(argv[1], "canon")) return mode_canon(n, argc > 3 ? atoi(argv[3]) : 0);
    if (!strcmp(argv[1], "negs")) return mode_negs(n);
    if (!strcmp(argv[1], "reject")) return mode_reject(n);
    if (!strcmp(argv[1], "vprof")) return mode_vprof(n);
    if (!strcmp(argv[1], "rejw")) return mode_rejw(n);
    return 2;
}
