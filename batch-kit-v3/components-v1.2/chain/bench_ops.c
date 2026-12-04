#include <stdio.h>
#include <x86intrin.h>
#include "chain8.h"
__attribute__((target("avx512f,avx512ifma"))) int main(void) {
    struct8_t s; theta8_t P; uint64_t *w = (uint64_t *)&s;
    for (size_t i = 0; i < sizeof s / 8; i++) w[i] = (i * 0x9e3779b97f4a7c15ULL) & ((1ULL << 50) - 1);
    w = (uint64_t *)&P; for (size_t i = 0; i < sizeof P / 8; i++) w[i] = (i * 0x5851f42d4c957f2dULL) & ((1ULL << 50) - 1);
    s.precomputation = 1; const int N = 20000; double bd = 1e30, be = 1e30, bc = 1e30;
    for (int r = 0; r < 7; r++) {
        uint64_t t = __rdtsc(); for (int i = 0; i < N; i++) theta8_DBL(&P, &s.inv_sqr, &s.inv_dual, &P);
        double d = (double)(__rdtsc() - t) / N / 8; if (d < bd) bd = d;
        t = __rdtsc(); for (int i = 0; i < N; i++) s8_eval(&P, &s, &P, 1);
        d = (double)(__rdtsc() - t) / N / 8; if (d < be) be = d;
        theta8_t A = P, B = P; t = __rdtsc(); for (int i = 0; i < N; i++) { s8_compute(&s, &A, &B, 1, 1); s.precomputation = 0; s8_precompute(&s); A = s.inv_dual; }
        d = (double)(__rdtsc() - t) / N / 8; if (d < bc) bc = d;
    }
    printf("per signature (TSC cyc): theta_DBL %.0f, eval(dual) %.0f, compute+checks+precomp %.0f\n", bd, be, bc);
    return 0;
}
