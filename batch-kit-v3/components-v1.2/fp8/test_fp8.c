// Validation driver: reads 8-lane batches from in.bin, writes results to out.bin.
// in.bin : uint64 nb, then per batch: a[8][7], b[8][7] (radix 2^52 limbs), a6[8][6], b6[8][6] (radix 2^64, < p)
// out.bin: per batch: mul[8][7], add[8][7], sub[8][7], official_mul[8][6]; then chain result chain[8][7] for batch 0
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fp8.h"

typedef uint64_t fp_t[6];
extern void sqisign_p324_3_broadwell_fp_mul(fp_t *o, const fp_t *a, const fp_t *b);

static void load8(fp8_t *x, const uint64_t v[8][7]) {
    for (int j = 0; j < 7; j++) { uint64_t tmp[8]; for (int k = 0; k < 8; k++) tmp[k] = v[k][j]; x->l[j] = _mm512_loadu_si512(tmp); }
}
static void store8(uint64_t v[8][7], const fp8_t *x) {
    for (int j = 0; j < 7; j++) { uint64_t tmp[8]; _mm512_storeu_si512(tmp, x->l[j]); for (int k = 0; k < 8; k++) v[k][j] = tmp[k]; }
}

int main(int argc, char **argv) {
    int chain = argc > 1 ? atoi(argv[1]) : 1000;
    FILE *fi = fopen("in.bin", "rb"), *fo = fopen("out.bin", "wb");
    uint64_t nb; if (fread(&nb, 8, 1, fi) != 1) return 1;
    uint64_t A[8][7], B[8][7], R[8][7], A6[8][6], B6[8][6], O6[8][6];
    fp8_t a, b, r, c;
    uint64_t A0[8][7], B0[8][7];
    for (uint64_t n = 0; n < nb; n++) {
        if (fread(A, 8, 56, fi) != 56 || fread(B, 8, 56, fi) != 56 || fread(A6, 8, 48, fi) != 48 || fread(B6, 8, 48, fi) != 48) return 2;
        if (n == 0) { memcpy(A0, A, sizeof A); memcpy(B0, B, sizeof B); }
        load8(&a, A); load8(&b, B);
        fp8_mul(&r, &a, &b); store8(R, &r); fwrite(R, 8, 56, fo);
        fp8_add(&r, &a, &b); store8(R, &r); fwrite(R, 8, 56, fo);
        fp8_sub(&r, &a, &b); store8(R, &r); fwrite(R, 8, 56, fo);
        for (int k = 0; k < 8; k++) sqisign_p324_3_broadwell_fp_mul(&O6[k], &A6[k], &B6[k]);
        fwrite(O6, 8, 48, fo);
    }
    // chained multiplications on batch 0: x <- x*y, `chain` times (tests the < 2p output invariant)
    load8(&c, A0); load8(&b, B0);
    for (int i = 0; i < chain; i++) fp8_mul(&c, &c, &b);
    store8(R, &c); fwrite(R, 8, 56, fo);
    fclose(fo); fclose(fi);
    printf("processed %llu batches (%llu elements), chain %d\n", (unsigned long long)nb, (unsigned long long)nb * 8, chain);
    return 0;
}
