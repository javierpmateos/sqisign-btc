// 8-lane port of SQIsign Round-3 theta_DBL (src/hd/ref/lvlx/theta_structure.c), precomputation already done.
// Official:  out = (H(S(H(S(in)))) * inv_sqr_null) ... exactly:
//   to_squared_theta(out,in); pointwise_square(out,out); pointwise_product(out,out,inv_sqr_null);
//   theta_hadamard(out,out); pointwise_product(out,out,inv_dual_null)
//
// Bound analysis (values are lazy, limbs normalized; mul needs inputs < 2^340 ~ 21,600p):
//   S1 sqr(in): needs in < 128p                  -> < 2p
//   S2 hadamard(B=2p), subs with offset 4p       -> < 8p
//   S3 sqr                                        -> < 2p
//   S4 mul by inv_sqr_null (< 2p)                 -> < 10p
//   S5 hadamard(B=10p), subs with offset 32p     -> < 52p
//   S6 mul by inv_dual_null (< 2p)                -> < 10p   (so outputs can be fed back: 10p < 128p)
// The hadamard is rewritten so every subtraction subtracts a sum of two inputs (< 2B):
//   X = (x+y)+(z+t), Y = (x+z)-(y+t), Z = (x+y)-(z+t), T = (x+t)-(y+z)   (same values as the official)
#ifndef THETA8_H
#define THETA8_H
#include "fp8.h"

typedef struct { fp2_8_t x, y, z, t; } theta8_t;

FP8_INL void theta8_hadamard(theta8_t *o, const theta8_t *in, const uint64_t OFF[7]) {
    fp2_8_t sxy, szt, sxz, syt, sxt, syz;
    fp2_8_add(&sxy, &in->x, &in->y); fp2_8_add(&szt, &in->z, &in->t);
    fp2_8_add(&sxz, &in->x, &in->z); fp2_8_add(&syt, &in->y, &in->t);
    fp2_8_add(&sxt, &in->x, &in->t); fp2_8_add(&syz, &in->y, &in->z);
    fp2_8_add(&o->x, &sxy, &szt);
    fp2_8_sub_off(&o->y, &sxz, &syt, OFF);
    fp2_8_sub_off(&o->z, &sxy, &szt, OFF);
    fp2_8_sub_off(&o->t, &sxt, &syz, OFF);
}
FP8_INL void theta8_square(theta8_t *o, const theta8_t *in) {
    fp2_8_sqr(&o->x, &in->x); fp2_8_sqr(&o->y, &in->y); fp2_8_sqr(&o->z, &in->z); fp2_8_sqr(&o->t, &in->t);
}
FP8_INL void theta8_product(theta8_t *o, const theta8_t *a, const theta8_t *b) {
    fp2_8_mul(&o->x, &a->x, &b->x); fp2_8_mul(&o->y, &a->y, &b->y); fp2_8_mul(&o->z, &a->z, &b->z); fp2_8_mul(&o->t, &a->t, &b->t);
}
// in < 128p, inv_sqr_null and inv_dual_null < 2p; out < 10p. out may alias in.
static inline __attribute__((target("avx512f,avx512ifma")))
void theta8_DBL(theta8_t *out, const theta8_t *inv_sqr_null, const theta8_t *inv_dual_null, const theta8_t *in) {
    theta8_t a, b;
    theta8_square(&a, in);
    theta8_hadamard(&b, &a, FP8_4P);
    theta8_square(&a, &b);
    theta8_product(&b, &a, inv_sqr_null);
    theta8_hadamard(&a, &b, FP8_32P);
    theta8_product(out, &a, inv_dual_null);
}
#endif
