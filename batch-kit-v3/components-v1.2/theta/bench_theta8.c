// Same-session benchmark on REAL dumped calls: official scalar theta_DBL (clean nist-v3 build) vs 8-lane port.
// Uses the first 64 real calls (8 batches of 8). Reports TSC cycles per theta_DBL (per signature-lane).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <x86intrin.h>
#include "theta8.h"

typedef uint64_t fp_t[6];
typedef struct { fp_t re, im; } fp2_t;
typedef struct { fp2_t x, y, z, t; } theta_point_t;
typedef struct { theta_point_t inv_dual_null_point, dbl_data, inv_sqr_null_point; bool precomputation; } theta_structure_t;
extern void sqisign_p324_3_broadwell_theta_DBL(theta_point_t *out, theta_structure_t *A, const theta_point_t *in);

typedef uint64_t rec_t[3][4][2][7];
#define NB 8          /* batches of 8 lanes */
#define NREC (8 * NB)
#define ITERS 3000

static void gather(theta8_t *P, rec_t *R, int which) {
    fp2_8_t *c[4] = {&P->x, &P->y, &P->z, &P->t};
    for (int k = 0; k < 4; k++) for (int ri = 0; ri < 2; ri++) for (int j = 0; j < 7; j++) {
        uint64_t v[8]; for (int lane = 0; lane < 8; lane++) v[lane] = R[lane][which][k][ri][j];
        (ri ? &c[k]->im : &c[k]->re)->l[j] = _mm512_loadu_si512(v);
    }
}

__attribute__((target("avx512f,avx512ifma"))) int main(void) {
    // official-format real records from the dump
    FILE *fd = fopen("dump.bin", "rb");
    theta_point_t raw[NREC][4];
    if (!fd || fread(raw, sizeof raw, 1, fd) != 1) return 1; fclose(fd);
    theta_structure_t A[NREC]; theta_point_t P[NREC], Q[NREC];
    for (int r = 0; r < NREC; r++) {
        memset(&A[r], 0, sizeof A[r]);
        A[r].inv_sqr_null_point = raw[r][0]; A[r].inv_dual_null_point = raw[r][1]; A[r].precomputation = true;
        P[r] = raw[r][2];
    }
    // 8-lane inputs from the converted file (same calls, same order)
    FILE *fi = fopen("in8.bin", "rb"); uint64_t n; if (!fi || fread(&n, 8, 1, fi) != 1) return 2;
    rec_t *R = malloc(NREC * sizeof(rec_t)); if (fread(R, sizeof(rec_t), NREC, fi) != NREC) return 3; fclose(fi);
    theta8_t isq[NB], idu[NB], X[NB], Y[NB];
    for (int b = 0; b < NB; b++) { gather(&isq[b], R + 8 * b, 0); gather(&idu[b], R + 8 * b, 1); gather(&X[b], R + 8 * b, 2); }

    double res[2][2];
    for (int rep = 0; rep < 2; rep++) {
        uint64_t t0;
        // official: throughput over 64 independent real calls; latency: chained on call 0
        t0 = __rdtsc();
        for (int it = 0; it < ITERS; it++) for (int r = 0; r < NREC; r++) sqisign_p324_3_broadwell_theta_DBL(&Q[r], &A[r], &P[r]);
        res[0][1] = (double)(__rdtsc() - t0) / ITERS / NREC;
        theta_point_t c = P[0];
        t0 = __rdtsc();
        for (int it = 0; it < ITERS * 8; it++) sqisign_p324_3_broadwell_theta_DBL(&c, &A[0], &c);
        res[0][0] = (double)(__rdtsc() - t0) / (ITERS * 8);
        // 8-lane: throughput over 8 independent batches; latency: chained on batch 0 (cost per lane)
        t0 = __rdtsc();
        for (int it = 0; it < ITERS; it++) for (int b = 0; b < NB; b++) theta8_DBL(&Y[b], &isq[b], &idu[b], &X[b]);
        res[1][1] = (double)(__rdtsc() - t0) / ITERS / NREC;
        theta8_t z = X[0];
        t0 = __rdtsc();
        for (int it = 0; it < ITERS; it++) theta8_DBL(&z, &isq[0], &idu[0], &z);
        res[1][0] = (double)(__rdtsc() - t0) / ITERS / 8;
        volatile uint64_t sink = Q[5].x.re[0] ^ c.y.im[1]; uint64_t s8[8]; _mm512_storeu_si512(s8, z.t.im.l[3]); sink ^= s8[2]; _mm512_storeu_si512(s8, Y[3].x.re.l[0]); sink ^= s8[1]; (void)sink;
    }
    printf("theta_DBL on real data, TSC cycles per doubling (per signature)\n");
    printf("%-22s %10s %12s\n", "", "chained", "independent");
    printf("%-22s %10.0f %12.0f\n", "official scalar", res[0][0], res[0][1]);
    printf("%-22s %10.0f %12.0f\n", "8-lane IFMA (per lane)", res[1][0], res[1][1]);
    printf("speedup (independent)  %.2fx   (chained %.2fx)\n", res[0][1] / res[1][1], res[0][0] / res[1][0]);
    return 0;
}
