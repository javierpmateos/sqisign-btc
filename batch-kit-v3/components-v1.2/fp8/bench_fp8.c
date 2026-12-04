// Same-session benchmark: 8-lane IFMA field ops vs the official scalar SQIsign asm (p = 3*2^324 - 1).
// Reports TSC cycles per FIELD ELEMENT operation (8-lane cost / 8), latency and throughput.
#include <stdio.h>
#include <string.h>
#include <x86intrin.h>
#include "fp8.h"

typedef uint64_t fp_t[6];
#define NS(x) sqisign_p324_3_broadwell_##x
extern void NS(fp_mul)(fp_t *o, const fp_t *a, const fp_t *b);
extern void NS(fp_add)(fp_t *o, const fp_t *a, const fp_t *b);
extern void NS(fp_sub)(fp_t *o, const fp_t *a, const fp_t *b);

#define N 200000
#define K 4   /* independent chains for throughput */

static void rnd8(fp8_t *x, uint64_t s) {
    for (int j = 0; j < 7; j++) { uint64_t v[8]; for (int k = 0; k < 8; k++) { s = s * 6364136223846793005ULL + 1442695040888963407ULL; v[k] = (s >> 12) & ((1ULL << 52) - 1); } if (j == 6) for (int k = 0; k < 8; k++) v[k] &= 0x1fff; x->l[j] = _mm512_loadu_si512(v); }
}
static void rnd1(fp_t x, uint64_t s) { for (int i = 0; i < 6; i++) { s = s * 6364136223846793005ULL + 1442695040888963407ULL; x[i] = s; } x[5] &= 0x0000ffffffffffffULL; }

__attribute__((target("avx512f,avx512ifma"))) int main(void) {
    fp8_t a[K], b; fp_t f[K], g;
    for (int k = 0; k < K; k++) { rnd8(&a[k], 7 + k); rnd1(f[k], 17 + k); }
    rnd8(&b, 99); rnd1(g, 98);
    double r[2][3][2];   // [impl][op][lat/thr]
    uint64_t t0;
    for (int rep = 0; rep < 2; rep++) {   // run twice, keep the second (warm)
        // ---- 8-lane ----
        t0 = __rdtsc(); for (int i = 0; i < N; i++) fp8_mul(&a[0], &a[0], &b); r[1][0][0] = (double)(__rdtsc() - t0) / N / 8;
        t0 = __rdtsc(); for (int i = 0; i < N; i++) for (int k = 0; k < K; k++) fp8_mul(&a[k], &a[k], &b); r[1][0][1] = (double)(__rdtsc() - t0) / N / K / 8;
        t0 = __rdtsc(); for (int i = 0; i < N; i++) { fp8_add(&a[0], &a[0], &b); fp8_sub(&a[0], &a[0], &b); } r[1][1][0] = (double)(__rdtsc() - t0) / N / 2 / 8;
        t0 = __rdtsc(); for (int i = 0; i < N; i++) for (int k = 0; k < K; k++) { fp8_add(&a[k], &a[k], &b); fp8_sub(&a[k], &a[k], &b); } r[1][1][1] = (double)(__rdtsc() - t0) / N / K / 2 / 8;
        // ---- scalar official ----
        t0 = __rdtsc(); for (int i = 0; i < N; i++) NS(fp_mul)(&f[0], &f[0], &g); r[0][0][0] = (double)(__rdtsc() - t0) / N;
        t0 = __rdtsc(); for (int i = 0; i < N; i++) for (int k = 0; k < K; k++) NS(fp_mul)(&f[k], &f[k], &g); r[0][0][1] = (double)(__rdtsc() - t0) / N / K;
        t0 = __rdtsc(); for (int i = 0; i < N; i++) { NS(fp_add)(&f[0], &f[0], &g); NS(fp_sub)(&f[0], &f[0], &g); } r[0][1][0] = (double)(__rdtsc() - t0) / N / 2;
        t0 = __rdtsc(); for (int i = 0; i < N; i++) for (int k = 0; k < K; k++) { NS(fp_add)(&f[k], &f[k], &g); NS(fp_sub)(&f[k], &f[k], &g); } r[0][1][1] = (double)(__rdtsc() - t0) / N / K / 2;
    }
    printf("TSC cycles per field-element operation (8-lane cost divided by 8)\n");
    printf("%-10s %14s %14s %14s %14s %9s\n", "op", "scalar lat", "scalar thr", "8-lane lat", "8-lane thr", "thr gain");
    const char *nm[2] = {"mul", "add/sub"};
    for (int o = 0; o < 2; o++)
        printf("%-10s %14.2f %14.2f %14.2f %14.2f %8.2fx\n", nm[o], r[0][o][0], r[0][o][1], r[1][o][0], r[1][o][1], r[0][o][1] / r[1][o][1]);
    uint64_t sink[8]; _mm512_storeu_si512(sink, a[0].l[0]); volatile uint64_t s2 = sink[1] ^ f[0][2] ^ f[3][1]; (void)s2;
    return 0;
}
