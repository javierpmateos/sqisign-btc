// SQIsign-BTC field test: public (non-hardened) child key derivation on SQIsign Round 3 (the-sqisign @ nist-v3, p324_3).
// Standalone: needs only the-sqisign built after apply_hd.py. No OpenSSL, no other field-test patch.
//   hdtest hd N                       statistical test over N random tweaks + depth-5 chain
//   hdtest keygen                     pk=, sk= (hex)
//   hdtest derivepk <pk> <tweak16>    watch-only derivation (verification code only)
//   hdtest derivesk <sk> <tweak16>    signer derivation -> pk=, sk=
//   hdtest signsk <sk> <msg>          sig= (hex)
//   hdtest verify <pk> <sig> <msg>    1 / 0
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <sig.h>
#include <api.h>

#define PK CRYPTO_PUBLICKEYBYTES
#define SK CRYPTO_SECRETKEYBYTES
#define SG CRYPTO_BYTES
#define TWK 16

extern int sqisign_fieldtest_derive_child_pk(unsigned char *child_pk, const unsigned char *parent_pk, const unsigned char *tweak);
extern int sqisign_fieldtest_derive_child_sk(unsigned char *child_sk, unsigned char *child_pk, const unsigned char *parent_sk, const unsigned char *tweak);

static void rnd(unsigned char *b, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(b, 1, n, f) != n) { fprintf(stderr, "no randomness\n"); exit(3); }
    fclose(f);
}
static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static void stats(const char *name, double *v, int n) {
    qsort(v, n, sizeof(double), cmpd);
    printf("%-26s median %8.3f ms  IQR [%7.3f, %7.3f]  min %7.3f  max %7.3f  (n=%d)\n", name, v[n / 2], v[n / 4], v[(3 * n) / 4], v[0], v[n - 1], n);
}
static int sign(unsigned char *sig, const unsigned char *m, size_t ml, const unsigned char *sk) {
    unsigned long long sl = 0; return sqisign_sign_signature(sig, &sl, m, ml, sk);
}
static int verify(const unsigned char *sig, size_t sl, const unsigned char *m, size_t ml, const unsigned char *pk) {
    return sqisign_verify(sig, sl, m, ml, pk) == 0;
}
static void hex(const unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }
static int unhex(unsigned char *out, const char *h, size_t max) {
    size_t n = strlen(h) / 2; if (n > max) return -1;
    for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1; out[i] = (unsigned char)v; }
    return (int)n;
}

static int mode_hd(int n) {
    unsigned char pk[PK], sk[SK], cpk_pub[PK], cpk_sec[PK], csk[SK], opk[PK], sig[SG], msg[32], tw[TWK], tw2[TWK], prev[PK];
    sqisign_keypair(pk, sk); memset(prev, 0, PK);
    int pub_ok = 0, sec_ok = 0, same_pk = 0, verifies = 0, parent_rejects = 0, sibling_rejects = 0, distinct = 0, det = 0, ne_parent = 0;
    double *tp = malloc(n * sizeof(double)), *ts = malloc(n * sizeof(double)), *tsig = malloc(n * sizeof(double)), *tv = malloc(n * sizeof(double));
    for (int i = 0; i < n; i++) {
        rnd(tw, TWK); rnd(tw2, TWK); rnd(msg, 32);
        double t0 = now_ms(); pub_ok += sqisign_fieldtest_derive_child_pk(cpk_pub, pk, tw); tp[i] = now_ms() - t0;
        t0 = now_ms(); sec_ok += sqisign_fieldtest_derive_child_sk(csk, cpk_sec, sk, tw); ts[i] = now_ms() - t0;
        same_pk += memcmp(cpk_pub, cpk_sec, PK) == 0;
        ne_parent += memcmp(cpk_pub, pk, PK) != 0;
        distinct += memcmp(cpk_pub, prev, PK) != 0; memcpy(prev, cpk_pub, PK);
        sqisign_fieldtest_derive_child_pk(opk, pk, tw); det += memcmp(opk, cpk_pub, PK) == 0;
        t0 = now_ms(); sign(sig, msg, 32, csk); tsig[i] = now_ms() - t0;
        t0 = now_ms(); verifies += verify(sig, SG, msg, 32, cpk_pub); tv[i] = now_ms() - t0;
        parent_rejects += !verify(sig, SG, msg, 32, pk);
        sqisign_fieldtest_derive_child_pk(opk, pk, tw2);
        sibling_rejects += !verify(sig, SG, msg, 32, opk);
    }
    printf("Public child-key derivation on SQIsign Round 3 (n=%d tweaks, one parent)\n", n);
    printf("  public derivation succeeded (pk only):                 %d/%d\n", pub_ok, n);
    printf("  secret derivation succeeded (sk + tweak):              %d/%d\n", sec_ok, n);
    printf("  both routes give the SAME 83-byte child pk:            %d/%d\n", same_pk, n);
    printf("  public derivation deterministic:                       %d/%d\n", det, n);
    printf("  child pk != parent pk / != previous child:             %d/%d  %d/%d\n", ne_parent, n, distinct, n);
    printf("  child signature verifies under publicly derived pk:    %d/%d   (unmodified verifier)\n", verifies, n);
    printf("  same signature rejected under parent / under sibling:  %d/%d  %d/%d\n", parent_rejects, n, sibling_rejects, n);
    stats("public derive (pk only)", tp, n); stats("secret derive (sk)", ts, n);
    stats("sign with child sk", tsig, n); stats("verify under child pk", tv, n);
    int depth_ok = 1; unsigned char ppk[PK], psk[SK]; memcpy(ppk, pk, PK); memcpy(psk, sk, SK);
    for (int d = 1; d <= 5; d++) {
        rnd(tw, TWK); rnd(msg, 32);
        int a = sqisign_fieldtest_derive_child_pk(cpk_pub, ppk, tw), b = sqisign_fieldtest_derive_child_sk(csk, cpk_sec, psk, tw);
        sign(sig, msg, 32, csk);
        int ok = a && b && memcmp(cpk_pub, cpk_sec, PK) == 0 && verify(sig, SG, msg, 32, cpk_pub);
        printf("  depth %d: routes agree and signature verifies: %s\n", d, ok ? "yes" : "NO"); depth_ok &= ok;
        memcpy(ppk, cpk_pub, PK); memcpy(psk, csk, SK);
    }
    int pass = pub_ok == n && sec_ok == n && same_pk == n && det == n && verifies == n && parent_rejects == n && sibling_rejects == n && depth_ok;
    printf("RESULT: %s\n", pass ? "PASS" : "FAIL");
    return !pass;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "hd")) return mode_hd(argc > 2 ? atoi(argv[2]) : 50);
    if (argc == 2 && !strcmp(argv[1], "keygen")) {
        unsigned char pk[PK], sk[SK]; sqisign_keypair(pk, sk);
        printf("pk="); hex(pk, PK); printf("\nsk="); hex(sk, SK); printf("\n"); return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "derivepk")) {
        unsigned char pk[PK], cpk[PK], tw[TWK];
        if (unhex(pk, argv[2], PK) != PK || unhex(tw, argv[3], TWK) != TWK) return 2;
        if (!sqisign_fieldtest_derive_child_pk(cpk, pk, tw)) return 1;
        printf("pk="); hex(cpk, PK); printf("\n"); return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "derivesk")) {
        unsigned char sk[SK], csk[SK], cpk[PK], tw[TWK];
        if (unhex(sk, argv[2], SK) != SK || unhex(tw, argv[3], TWK) != TWK) return 2;
        if (!sqisign_fieldtest_derive_child_sk(csk, cpk, sk, tw)) return 1;
        printf("pk="); hex(cpk, PK); printf("\nsk="); hex(csk, SK); printf("\n"); return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "signsk")) {
        unsigned char sk[SK], sig[SG], m[4096];
        if (unhex(sk, argv[2], SK) != SK) return 2;
        int ml = unhex(m, argv[3], sizeof m); if (ml < 0 || sign(sig, m, ml, sk)) return 1;
        printf("sig="); hex(sig, SG); printf("\n"); return 0;
    }
    if (argc == 5 && !strcmp(argv[1], "verify")) {
        unsigned char pk[PK], sig[SG + 64], m[4096];
        int pl = unhex(pk, argv[2], PK), sl = unhex(sig, argv[3], sizeof sig), ml = unhex(m, argv[4], sizeof m);
        printf("%d\n", pl == PK && sl >= 0 && ml >= 0 && verify(sig, sl, m, ml, pk)); return 0;
    }
    fprintf(stderr, "usage: hdtest hd N | keygen | derivepk <pk> <tweak> | derivesk <sk> <tweak> | signsk <sk> <msg> | verify <pk> <sig> <msg>\n");
    return 2;
}
