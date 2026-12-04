// 8-lane port of the gluing ladder (gluing_special_xDBLADD / gluing_ladder), same formulas as the official code.
// Bounds: point coordinates < 10p in and out; A24.x and PQ.x < 10p.
#ifndef GLUE8_H
#define GLUE8_H
#include "../fp8/theta8.h"

#ifndef ECP8_DEFINED
#define ECP8_DEFINED
typedef struct { fp2_8_t x, z; } ecp8_t;
#endif

static inline __attribute__((target("avx512f,avx512ifma")))
void g8_xDBLADD(ecp8_t *R, ecp8_t *S, const ecp8_t *P, const ecp8_t *Q, const fp2_8_t *PQx, const fp2_8_t *A24x,
                const fp8_t *sPQ, const fp8_t *sA24) {
    fp2_8_t t0, t1, t2, Rx, Rz, Sx, Sz;
    fp2_8_add(&t0, &P->x, &P->z);
    fp2_8_sub_off(&t1, &P->x, &P->z, FP8_32P);
    fp2_8_sqr(&Rx, &t0);
    fp2_8_sub_off(&t2, &Q->x, &Q->z, FP8_32P);
    fp2_8_add(&Sx, &Q->x, &Q->z);
    fp2_8_mul(&t0, &t0, &t2);
    fp2_8_sqr(&Rz, &t1);
    fp2_8_mul(&t1, &t1, &Sx);
    fp2_8_sub_off(&t2, &Rx, &Rz, FP8_4P);
    fp2_8_mul(&Rx, &Rx, &Rz);
    fp2_8_mul_pre(&Sx, &t2, A24x, sA24);
    fp2_8_sub_off(&Sz, &t0, &t1, FP8_32P);
    fp2_8_add(&Rz, &Rz, &Sx);
    fp2_8_add(&Sx, &t0, &t1);
    fp2_8_mul(&Rz, &Rz, &t2);
    fp2_8_sqr(&Sz, &Sz);
    fp2_8_sqr(&Sx, &Sx);
    fp2_8_mul_pre(&Sz, &Sz, PQx, sPQ);
    R->x = Rx; R->z = Rz; S->x = Sx; S->z = Sz;
}

// out_even = [2^k]P, out_odd = [2^k]P - (P - Q) style ladder, exactly as gluing_ladder(Reven, Rodd, P, Q, PmQ, k)
static inline __attribute__((target("avx512f,avx512ifma")))
void g8_ladder(ecp8_t *Reven, ecp8_t *Rodd, const ecp8_t *P, const ecp8_t *Q, const fp2_8_t *PmQx, int k,
               const fp2_8_t *A24x) {
    ecp8_t R1 = *P, R0 = *Q;
    fp8_t sPQ, sA24; fp8_add(&sPQ, &PmQx->re, &PmQx->im); fp8_add(&sA24, &A24x->re, &A24x->im);
    for (int i = k; i > 0; i--) g8_xDBLADD(&R1, &R0, &R1, &R0, PmQx, A24x, &sPQ, &sA24);
    *Reven = R1; *Rodd = R0;
}
#endif
