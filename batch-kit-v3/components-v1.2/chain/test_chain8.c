// Run the 8-lane generic chain on real captured states; write end state; time it.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>
#include "chain8.h"

typedef uint64_t fpraw[7];
typedef fpraw ptraw[8];                 // x.re x.im y.re y.im z.re z.im t.re t.im
typedef struct { ptraw q1[5], q2[5], idu, isq; } rec_t;

static void ld(theta8_t *P, const rec_t *R, int lane0, int which, int k) {
    fp8_t *c[8] = {&P->x.re, &P->x.im, &P->y.re, &P->y.im, &P->z.re, &P->z.im, &P->t.re, &P->t.im};
    for (int e = 0; e < 8; e++)
        for (int j = 0; j < 7; j++) {
            uint64_t v[8];
            for (int L = 0; L < 8; L++) {
                const rec_t *r = &R[lane0 + L];
                const ptraw *pp = which == 0 ? &r->q1[k] : which == 1 ? &r->q2[k] : which == 2 ? &r->idu : &r->isq;
                v[L] = (*pp)[e][j];
            }
            c[e]->l[j] = _mm512_loadu_si512(v);
        }
}
static void st(FILE *f, const theta8_t *P, int L) {
    const fp8_t *c[8] = {&P->x.re, &P->x.im, &P->y.re, &P->y.im, &P->z.re, &P->z.im, &P->t.re, &P->t.im};
    for (int e = 0; e < 8; e++) { int64_t v[7]; for (int j = 0; j < 7; j++) { int64_t t[8]; _mm512_storeu_si512(t, c[e]->l[j]); v[j] = t[L]; } fwrite(v, 8, 7, f); }
}

typedef struct { theta8_t Q1[9], Q2[9]; struct8_t s; uint16_t todo[9]; } state_t;
static void init(state_t *S, const rec_t *R, int g) {
    memset(S, 0, sizeof *S);
    for (int k = 0; k < 5; k++) { ld(&S->Q1[k], R, 8 * g, 0, k); ld(&S->Q2[k], R, 8 * g, 1, k); }
    ld(&S->s.inv_dual, R, 8 * g, 2, 0); ld(&S->s.inv_sqr, R, 8 * g, 3, 0); S->s.precomputation = 1;
    uint16_t t0[5] = {195, 97, 48, 24, 12}; memcpy(S->todo, t0, sizeof t0);
}

__attribute__((target("avx512f,avx512ifma"))) int main(int argc, char **argv) {
    int reps = argc > 1 ? atoi(argv[1]) : 5;
    FILE *fi = fopen("chain_in.bin", "rb"); uint64_t n; if (!fi || fread(&n, 8, 1, fi) != 1) return 1;
    rec_t *R = malloc(n * sizeof(rec_t)); if (fread(R, sizeof(rec_t), n, fi) != n) return 2; fclose(fi);
    int G = n / 8;
    FILE *fo = fopen("chain_out.bin", "wb"); state_t *S = aligned_alloc(64, sizeof(state_t));
    chain_cnt_t cnt = {0}; int badlanes = 0;
    for (int g = 0; g < G; g++) {
        init(S, R, g);
        __mmask8 bad = chain8_generic(&S->s, S->Q1, S->Q2, S->todo, 4, 196, 1, g == 0 ? &cnt : NULL);
        badlanes += __builtin_popcount(bad);
        for (int L = 0; L < 8; L++) { st(fo, &S->s.inv_dual, L); st(fo, &S->s.dbl_data, L); }
    }
    fclose(fo);
    printf("groups %d (signatures %d), lanes failing checks: %d\n", G, 8 * G, badlanes);
    printf("per chain: %lu theta_DBL, %lu evals, %lu isogeny computes\n", cnt.dbl, cnt.eval, cnt.comp);
    // timing: best of reps over all groups
    double best = 1e30;
    for (int r = 0; r < reps; r++) {
        uint64_t t = 0;
        for (int g = 0; g < G; g++) {
            init(S, R, g);
            uint64_t t0 = __rdtsc();
            volatile __mmask8 b = chain8_generic(&S->s, S->Q1, S->Q2, S->todo, 4, 196, 1, NULL); (void)b;
            t += __rdtsc() - t0;
        }
        double per = (double)t / (8.0 * G); if (per < best) best = per;
    }
    printf("8-lane generic steps: %.3f Mcyc per signature (best of %d)\n", best / 1e6, reps);
    return 0;
}
