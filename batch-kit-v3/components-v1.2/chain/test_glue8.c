#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>
#include "glue8.h"

#define NV (2 * 2 + 4 * 8)                 // fp values per signature: 2 A24 (fp2) + 4 * (P1,P2 x,z fp2)
typedef uint64_t rec_t[NV][7];

static void ld2(fp2_8_t *a, rec_t *R, int g, int idx) {
    fp8_t *c[2] = {&a->re, &a->im};
    for (int e = 0; e < 2; e++) for (int j = 0; j < 7; j++) {
        uint64_t v[8]; for (int L = 0; L < 8; L++) v[L] = R[8 * g + L][idx + e][j];
        c[e]->l[j] = _mm512_loadu_si512(v);
    }
}
static void st2(FILE *f, const fp2_8_t *a, int L) {
    const fp8_t *c[2] = {&a->re, &a->im};
    for (int e = 0; e < 2; e++) { int64_t v[7]; for (int j = 0; j < 7; j++) { int64_t t[8]; _mm512_storeu_si512(t, c[e]->l[j]); v[j] = t[L]; } fwrite(v, 8, 7, f); }
}
typedef struct { fp2_8_t A24[2]; ecp8_t T[4][6][2]; } gst_t;
static const int NDBL[5] = {98, 49, 24, 12, 12};      // official gluing rule from todo 196

static void load(gst_t *S, rec_t *R, int g) {
    ld2(&S->A24[0], R, g, 0); ld2(&S->A24[1], R, g, 2);
    for (int w = 0; w < 4; w++) {
        ld2(&S->T[w][0][0].x, R, g, 4 + 8 * w); ld2(&S->T[w][0][0].z, R, g, 6 + 8 * w);
        ld2(&S->T[w][0][1].x, R, g, 8 + 8 * w); ld2(&S->T[w][0][1].z, R, g, 10 + 8 * w);
    }
}
__attribute__((target("avx512f,avx512ifma"))) static void run(gst_t *S) {
    for (int w = 0; w < 4; w++)
        for (int k = 1; k <= 5; k++)
            g8_ladder(&S->T[w][k][0], &S->T[w][k][1], &S->T[w][k - 1][0], &S->T[w][k - 1][1], &S->T[w][0][0].x,
                      NDBL[k - 1], &S->A24[w & 1]);
}
int main(void) {
    FILE *fi = fopen("glue_in.bin", "rb"); uint64_t n; if (!fi || fread(&n, 8, 1, fi) != 1) return 1;
    rec_t *R = malloc(n * sizeof(rec_t)); if (fread(R, sizeof(rec_t), n, fi) != n) return 2; fclose(fi);
    int G = n / 8; gst_t *S = aligned_alloc(64, sizeof(gst_t)); FILE *fo = fopen("glue_out.bin", "wb");
    for (int g = 0; g < G; g++) {
        load(S, R, g); run(S);
        for (int L = 0; L < 8; L++)
            for (int w = 0; w < 4; w++) for (int k = 1; k <= 5; k++) for (int c = 0; c < 2; c++) {
                st2(fo, &S->T[w][k][c].x, L); st2(fo, &S->T[w][k][c].z, L);
            }
    }
    fclose(fo);
    double best = 1e30;
    for (int r = 0; r < 5; r++) {
        uint64_t t = 0;
        for (int g = 0; g < G; g++) { load(S, R, g); uint64_t t0 = __rdtsc(); run(S); t += __rdtsc() - t0; }
        double per = (double)t / (8.0 * G); if (per < best) best = per;
    }
    printf("8-lane gluing ladders: %.3f Mcyc per signature (780 xDBLADD; %.0f cyc each)\n", best / 1e6, best / 780);
    return 0;
}
