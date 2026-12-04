// 8-lane arithmetic modulo p = 3*2^324 - 1 with AVX-512 IFMA (SQIsign Round 3, NIST-I prime).
// Layout: structure of arrays. An fp8_t holds 8 field elements; limb j of all 8 lanes is one __m512i.
// Representation: 7 limbs of 52 bits (364 bits). Montgomery form with R = 2^364.
//
// Invariants (lazy reduction, no final conditional subtraction):
//   * every limb is normalized (< 2^52) on input and output of every function;
//   * mul inputs must be < 2^340; mul output is < a*b/2^364 + p < 2p.
//   * add output < a + b; sub output = a - b + 4p (requires b < 4p), < a + 4p.
//   Callers keep values < 2^340 before multiplying (e.g. a handful of adds/subs between mults).
//
// Montgomery reduction uses the shape of p: p = 3*2^324 - 1, so -p^{-1} = 1 mod 2^52 and
// m*p = m*3*2^324 - m. One reduction step: m = t_i mod 2^52; t_i -= m (carry the rest up);
// t_{i+6} += (3m mod 2^40) << 12; t_{i+7} += 3m >> 40   (because 2^324 = 2^(6*52+12)).
#ifndef FP8_H
#define FP8_H
#include <stdint.h>
#include <immintrin.h>
#include "fp8_consts.h"

#define FP8_LIMBS 7
typedef struct { __m512i l[FP8_LIMBS]; } fp8_t;

#define FP8_INL static inline __attribute__((always_inline, target("avx512f,avx512ifma")))

FP8_INL __m512i fp8_mask52(void) { return _mm512_set1_epi64((1ULL << 52) - 1); }

// propagate carries so every limb is < 2^52 (signed carries allowed: arithmetic shift)
FP8_INL void fp8_normalize(fp8_t *r) {
    const __m512i M = fp8_mask52();
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS - 1; j++) {
        __m512i c = _mm512_srai_epi64(r->l[j], 52);
        r->l[j] = _mm512_and_si512(r->l[j], M);
        r->l[j + 1] = _mm512_add_epi64(r->l[j + 1], c);
    }
}

FP8_INL void fp8_add(fp8_t *r, const fp8_t *a, const fp8_t *b) {
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++) r->l[j] = _mm512_add_epi64(a->l[j], b->l[j]);
    fp8_normalize(r);
}

FP8_INL void fp8_sub(fp8_t *r, const fp8_t *a, const fp8_t *b) {
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++)
        r->l[j] = _mm512_sub_epi64(_mm512_add_epi64(a->l[j], _mm512_set1_epi64(FP8_4P[j])), b->l[j]);
    fp8_normalize(r);
}

FP8_INL void fp8_mul(fp8_t *r, const fp8_t *a, const fp8_t *b) {
    const __m512i M = fp8_mask52(), M40 = _mm512_set1_epi64((1ULL << 40) - 1);
    __m512i t[2 * FP8_LIMBS];
    #pragma GCC unroll 16
    for (int k = 0; k < 2 * FP8_LIMBS; k++) t[k] = _mm512_setzero_si512();
    // schoolbook product: 49 low + 49 high halves; each column stays < 14 * 2^52 < 2^56
    #pragma GCC unroll 8
    for (int i = 0; i < FP8_LIMBS; i++) {
        #pragma GCC unroll 8
        for (int j = 0; j < FP8_LIMBS; j++) {
            t[i + j]     = _mm512_madd52lo_epu64(t[i + j],     a->l[i], b->l[j]);
            t[i + j + 1] = _mm512_madd52hi_epu64(t[i + j + 1], a->l[i], b->l[j]);
        }
    }
    // Montgomery reduction specialized to p = 3*2^324 - 1 (no multiplications by p)
    #pragma GCC unroll 8
    for (int i = 0; i < FP8_LIMBS; i++) {
        t[i + 1] = _mm512_add_epi64(t[i + 1], _mm512_srli_epi64(t[i], 52));
        __m512i m = _mm512_and_si512(t[i], M);
        __m512i v = _mm512_add_epi64(m, _mm512_slli_epi64(m, 1));          // 3m < 2^54
        t[i + 6] = _mm512_add_epi64(t[i + 6], _mm512_slli_epi64(_mm512_and_si512(v, M40), 12));
        t[i + 7] = _mm512_add_epi64(t[i + 7], _mm512_srli_epi64(v, 40));
    }
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++) r->l[j] = t[FP8_LIMBS + j];
    fp8_normalize(r);
}

FP8_INL void fp8_sqr(fp8_t *r, const fp8_t *a) { fp8_mul(r, a, a); }   // TODO: dedicated squaring

// r = a - b + OFF, OFF a multiple of p given in radix 2^52. Requires b < OFF. Output < a + OFF.
FP8_INL void fp8_sub_off(fp8_t *r, const fp8_t *a, const fp8_t *b, const uint64_t OFF[7]) {
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++)
        r->l[j] = _mm512_sub_epi64(_mm512_add_epi64(a->l[j], _mm512_set1_epi64(OFF[j])), b->l[j]);
    fp8_normalize(r);
}

// Lane mask of x == 0 (mod p), for 0 <= x < 64p. Conditionally subtracts 32p,16p,...,p, then tests all limbs zero.
#include "fp8_pmul.h"
static inline __attribute__((target("avx512f,avx512ifma"))) __mmask8 fp8_is_zero_mask(const fp8_t *x) {
    fp8_t r = *x, s;
    const uint64_t *K[6] = {FP8_PM32, FP8_PM16, FP8_PM8, FP8_PM4, FP8_PM2, FP8_PM1};
    for (int k = 0; k < 6; k++) {
        for (int j = 0; j < FP8_LIMBS; j++) s.l[j] = _mm512_sub_epi64(r.l[j], _mm512_set1_epi64(K[k][j]));
        fp8_normalize(&s);
        __mmask8 ge = _mm512_cmpge_epi64_mask(s.l[FP8_LIMBS - 1], _mm512_setzero_si512());   // no borrow out
        for (int j = 0; j < FP8_LIMBS; j++) r.l[j] = _mm512_mask_mov_epi64(r.l[j], ge, s.l[j]);
    }
    __m512i acc = r.l[0];
    for (int j = 1; j < FP8_LIMBS; j++) acc = _mm512_or_si512(acc, r.l[j]);
    return _mm512_cmpeq_epi64_mask(acc, _mm512_setzero_si512());
}

// ---------------- F_p^2 = F_p[i]/(i^2+1), 8 lanes ----------------
typedef struct { fp8_t re, im; } fp2_8_t;

FP8_INL void fp2_8_add(fp2_8_t *r, const fp2_8_t *a, const fp2_8_t *b) { fp8_add(&r->re, &a->re, &b->re); fp8_add(&r->im, &a->im, &b->im); }
FP8_INL void fp2_8_sub_off(fp2_8_t *r, const fp2_8_t *a, const fp2_8_t *b, const uint64_t OFF[7]) {
    fp8_sub_off(&r->re, &a->re, &b->re, OFF); fp8_sub_off(&r->im, &a->im, &b->im, OFF);
}
// Karatsuba. Output components < 6p (re) and < 10p (im). Inputs: any values with a0+a1, b0+b1 < 2^340.
FP8_INL void fp2_8_mul(fp2_8_t *c, const fp2_8_t *a, const fp2_8_t *b) {
    fp8_t t0, t1, t2, sa, sb, u;
    fp8_mul(&t0, &a->re, &b->re);
    fp8_mul(&t1, &a->im, &b->im);
    fp8_add(&sa, &a->re, &a->im);
    fp8_add(&sb, &b->re, &b->im);
    fp8_mul(&t2, &sa, &sb);
    fp8_sub_off(&c->re, &t0, &t1, FP8_4P);       // t1 < 2p
    fp8_sub_off(&u, &t2, &t0, FP8_4P);           // t0 < 2p
    fp8_sub_off(&c->im, &u, &t1, FP8_4P);
}
// (a0+a1)(a0-a1) and 2*a0*a1. Requires a1 < 128p. Output components < 2p.
FP8_INL void fp2_8_sqr(fp2_8_t *c, const fp2_8_t *a) {
    fp8_t s, d, e;
    fp8_add(&s, &a->re, &a->im);
    fp8_sub_off(&d, &a->re, &a->im, FP8_128P);
    fp8_add(&e, &a->re, &a->re);
    fp8_mul(&c->im, &e, &a->im);
    fp8_mul(&c->re, &s, &d);
}

#endif
