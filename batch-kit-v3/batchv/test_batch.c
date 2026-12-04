#include "batch_verify.c"
#include <time.h>
static int hexd(char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
static size_t unhex(unsigned char *o, const char *h) { size_t n = strlen(h) / 2; for (size_t i = 0; i < n; i++) o[i] = hexd(h[2*i]) << 4 | hexd(h[2*i+1]); return n; }
typedef struct { unsigned char pk[128], sig[256], m[256]; size_t ml; } item_t;
static int official(const item_t *it) {
    public_key_t pk; signature_t sig; public_key_from_bytes(&pk, it->pk); signature_from_bytes(&sig, it->sig);
    return protocols_verify(&sig, &pk, it->m, it->ml);
}
static int run_batch(item_t *I, int n, int *res, lane_t *Ln) {
    for (int b = 0; b + 8 <= n; b += 8) {
        const unsigned char *pk[8], *sg[8], *mm[8]; size_t ll[8];
        for (int L = 0; L < 8; L++) { pk[L] = I[b+L].pk; sg[L] = I[b+L].sig; mm[L] = I[b+L].m; ll[L] = I[b+L].ml; }
        int ok = batch_verify8(pk, sg, mm, ll, Ln);
        for (int L = 0; L < 8; L++) res[b+L] = ok >> L & 1;
    }
    return 0;
}
int main(int argc, char **argv) {
    int reps = argc > 1 ? atoi(argv[1]) : 3;
    item_t *V = calloc(200, sizeof(item_t)); FILE *f = fopen("dataset.txt", "r"); char a[512], b[1024], c[512]; int n = 0;
    while (n < 200 && fscanf(f, "%511s %1023s %511s", a, b, c) == 3) { unhex(V[n].pk, a); unhex(V[n].sig, b); V[n].ml = unhex(V[n].m, c); n++; }
    lane_t *Ln = aligned_alloc(64, 8 * sizeof(lane_t)); int *r1 = calloc(2000, sizeof(int)), *r2 = calloc(2000, sizeof(int));
    // agreement on valid signatures
    bisc_check = 1; glue_check = 1; mont_check = 1; run_batch(V, n, r2, Ln); bisc_check = 0; glue_check = 0; mont_check = 0;
    printf("8-lane normalisations/splitting: %d values compared with the reference, %d mismatches\n", mont_checked, mont_mismatch);
    printf("gluing evaluation: %d coordinates compared with the reference, %d mismatches\n", glue_checked, glue_mismatch); int acc = 0, agree = 0;
    printf("bi-scalar: %d calls compared with the reference, %d mismatches; %d lanes needed the final ec_mul\n", bisc_calls, bisc_mismatch, bisc_mul);
    for (int i = 0; i < n; i++) { r1[i] = official(&V[i]); acc += r2[i]; agree += r1[i] == r2[i]; }
    printf("valid set: batch accepts %d/%d, agrees with official on %d/%d\n", acc, n, agree, n);
    // invalid / mixed set: 4 mutations per signature, interleaved with valid ones
    item_t *M = calloc(1000, sizeof(item_t)); int nm = 0; srand(7);
    for (int i = 0; i < n; i++) {
        M[nm++] = V[i];
        item_t x = V[i]; x.m[rand() % x.ml] ^= 1 << (rand() % 8); M[nm++] = x;            // message bit
        x = V[i]; x.sig[rand() % 200] ^= 1 << (rand() % 8); M[nm++] = x;                   // signature bit
        x = V[i]; memcpy(x.pk, V[(i + 1) % n].pk, 83); M[nm++] = x;                        // another key
        x = V[i]; x.sig[184 + rand() % 16] ^= 0xff; M[nm++] = x;                           // challenge bytes region
    }
    for (int i = nm - 1; i > 0; i--) { int j = rand() % (i + 1); item_t t = M[i]; M[i] = M[j]; M[j] = t; }
    run_batch(M, nm, r2, Ln); int ag = 0, a1 = 0, a2 = 0;
    for (int i = 0; i < nm; i++) { r1[i] = official(&M[i]); ag += r1[i] == r2[i]; a1 += r1[i]; a2 += r2[i]; }
    printf("mixed set (%d items, shuffled): official accepts %d, batch accepts %d, agreement %d/%d\n", nm, a1, a2, ag, nm);
    // timing on the valid set, same core, alternating
    double bo = 1e30, bb = 1e30;
    for (int r = 0; r < reps; r++) {
        uint64_t t0 = __rdtsc(); for (int i = 0; i < n; i++) r1[i] = official(&V[i]); uint64_t t1 = __rdtsc();
        run_batch(V, n, r2, Ln); uint64_t t2 = __rdtsc();
        double o = (double)(t1 - t0) / n, bt = (double)(t2 - t1) / n;
        if (o < bo) bo = o; if (bt < bb) bb = bt;
        printf("rep %d: official %.3f Mcyc/sig, batch %.3f Mcyc/sig, ratio %.2fx\n", r, o / 1e6, bt / 1e6, o / bt);
    }
    printf("best: official %.3f, batch %.3f Mcyc/sig -> %.2fx\n", bo / 1e6, bb / 1e6, bo / bb);
    return 0;
}
