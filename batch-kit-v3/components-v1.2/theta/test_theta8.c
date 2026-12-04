// Runs the 8-lane theta_DBL on real dumped calls (in8.bin, from theta_io.py) and writes out8.bin;
// also chains CHAIN doublings on the first 8 calls (chain8.bin).
// in8.bin: uint64 n; per call: isq, idu, in (each 4 coords x {re,im} x 7 limbs, Montgomery R=2^364)
#include <stdio.h>
#include <stdlib.h>
#include "theta8.h"

typedef uint64_t rec_t[3][4][2][7];

static void gather(theta8_t *P, rec_t *R, int which) {   // 8 records -> one 8-lane point
    fp2_8_t *c[4] = {&P->x, &P->y, &P->z, &P->t};
    for (int k = 0; k < 4; k++) for (int ri = 0; ri < 2; ri++) for (int j = 0; j < 7; j++) {
        uint64_t v[8]; for (int lane = 0; lane < 8; lane++) v[lane] = R[lane][which][k][ri][j];
        fp8_t *f = ri ? &c[k]->im : &c[k]->re; f->l[j] = _mm512_loadu_si512(v);
    }
}
static void scatter(FILE *fo, const theta8_t *P) {        // writes 8 records (lane-major)
    const fp2_8_t *c[4] = {&P->x, &P->y, &P->z, &P->t};
    uint64_t buf[8][4][2][7];
    for (int k = 0; k < 4; k++) for (int ri = 0; ri < 2; ri++) for (int j = 0; j < 7; j++) {
        uint64_t v[8]; _mm512_storeu_si512(v, (ri ? &c[k]->im : &c[k]->re)->l[j]);
        for (int lane = 0; lane < 8; lane++) buf[lane][k][ri][j] = v[lane];
    }
    fwrite(buf, sizeof buf, 1, fo);
}

__attribute__((target("avx512f,avx512ifma"))) int main(int argc, char **argv) {
    int chain = argc > 1 ? atoi(argv[1]) : 100;
    FILE *fi = fopen("in8.bin", "rb"); uint64_t n; if (!fi || fread(&n, 8, 1, fi) != 1) return 1;
    rec_t *R = malloc(n * sizeof(rec_t)); if (fread(R, sizeof(rec_t), n, fi) != n) return 2; fclose(fi);
    FILE *fo = fopen("out8.bin", "wb");
    theta8_t isq, idu, P;
    for (uint64_t b = 0; b < n / 8; b++) {
        gather(&isq, R + 8 * b, 0); gather(&idu, R + 8 * b, 1); gather(&P, R + 8 * b, 2);
        theta8_DBL(&P, &isq, &idu, &P);
        scatter(fo, &P);
    }
    fclose(fo);
    gather(&isq, R, 0); gather(&idu, R, 1); gather(&P, R, 2);
    for (int i = 0; i < chain; i++) theta8_DBL(&P, &isq, &idu, &P);
    fo = fopen("chain8.bin", "wb"); scatter(fo, &P); fclose(fo);
    printf("8-lane theta_DBL on %llu real calls, chain %d\n", (unsigned long long)n, chain);
    return 0;
}
