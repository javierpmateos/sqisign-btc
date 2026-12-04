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
    fp2_8_t sxy, szt, sxz, syt, sxt, syz;      // first level left unnormalized: each feeds one add/sub_off
    fp2_8_add_raw(&sxy, &in->x, &in->y); fp2_8_add_raw(&szt, &in->z, &in->t);
    fp2_8_add_raw(&sxz, &in->x, &in->z); fp2_8_add_raw(&syt, &in->y, &in->t);
    fp2_8_add_raw(&sxt, &in->x, &in->t); fp2_8_add_raw(&syz, &in->y, &in->z);
    fp2_8_add(&o->x, &sxy, &szt);
    fp2_8_sub_off(&o->y, &sxz, &syt, OFF);
    fp2_8_sub_off(&o->z, &sxy, &szt, OFF);
    fp2_8_sub_off(&o->t, &sxt, &syz, OFF);
}
FP8_INL void theta8_square(theta8_t *o, const theta8_t *in) {
    fp2_8_sqr(&o->x, &in->x); fp2_8_sqr(&o->y, &in->y); fp2_8_sqr(&o->z, &in->z); fp2_8_sqr(&o->t, &in->t);
}
FP8_INL void theta8_square_raw(theta8_t *o, const theta8_t *in) {
    fp2_8_sqr_raw(&o->x, &in->x); fp2_8_sqr_raw(&o->y, &in->y); fp2_8_sqr_raw(&o->z, &in->z); fp2_8_sqr_raw(&o->t, &in->t);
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
// ---- variants with precomputed re+im sums of a constant theta point (inv_sqr_null, inv_dual_null) ----
typedef struct { fp8_t x, y, z, t; } theta8_sum_t;
FP8_INL void theta8_sums(theta8_sum_t *s, const theta8_t *b) {
    fp8_add(&s->x, &b->x.re, &b->x.im); fp8_add(&s->y, &b->y.re, &b->y.im);
    fp8_add(&s->z, &b->z.re, &b->z.im); fp8_add(&s->t, &b->t.re, &b->t.im);
}
FP8_INL void theta8_product_pre(theta8_t *o, const theta8_t *a, const theta8_t *b, const theta8_sum_t *sb) {
    fp2_8_mul_pre(&o->x, &a->x, &b->x, &sb->x); fp2_8_mul_pre(&o->y, &a->y, &b->y, &sb->y);
    fp2_8_mul_pre(&o->z, &a->z, &b->z, &sb->z); fp2_8_mul_pre(&o->t, &a->t, &b->t, &sb->t);
}
FP8_INL void theta8_product_pre_raw(theta8_t *o, const theta8_t *a, const theta8_t *b, const theta8_sum_t *sb) {
    fp2_8_mul_pre_raw(&o->x, &a->x, &b->x, &sb->x); fp2_8_mul_pre_raw(&o->y, &a->y, &b->y, &sb->y);
    fp2_8_mul_pre_raw(&o->z, &a->z, &b->z, &sb->z); fp2_8_mul_pre_raw(&o->t, &a->t, &b->t, &sb->t);
}
static inline __attribute__((target("avx512f,avx512ifma")))
void theta8_DBL_pre(theta8_t *out, const theta8_t *inv_sqr_null, const theta8_sum_t *ssq,
                    const theta8_t *inv_dual_null, const theta8_sum_t *sdu, const theta8_t *in) {
    theta8_t a, b;
    theta8_square_raw(&a, in);                 // raw: feeds the Hadamard only
    theta8_hadamard(&b, &a, FP8_4P);
    theta8_square(&a, &b);
    theta8_product_pre_raw(&b, &a, inv_sqr_null, ssq);   // raw: feeds the Hadamard only
    theta8_hadamard(&a, &b, FP8_32P);
    theta8_product_pre(out, &a, inv_dual_null, sdu);
}
#endif
