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
#ifndef FP8_BOUNDS
typedef struct { __m512i l[FP8_LIMBS]; } fp8_t;
#define FP8_INL static inline __attribute__((always_inline, target("avx512f,avx512ifma")))
#define FP8_B(stmt)
#else
// ---- Bound checker: every fp8_t carries a worst-case bound b (value < b*p), propagated by the same code paths.
// Preconditions are checked against b, not against the data, so one run proves them for every input. ----
#include <stdio.h>
typedef struct { __m512i l[FP8_LIMBS]; double b; int u; } fp8_t;
#define FP8_INL static inline __attribute__((noinline, target("avx512f,avx512ifma")))
#define FP8_B(stmt) stmt
#define FP8_LIMB_FIT 3.665e11          /* 2^364 / p: value must fit 7 limbs of 52 bits */
static long fp8_bound_checks = 0, fp8_bound_fails = 0;
__attribute__((noinline)) static void fp8_bfail(const char *what, double x, double y) {
    if (fp8_bound_fails++ < 20) fprintf(stderr, "BOUND VIOLATION %s: %.3g p, %.3g p\n", what, x, y);
}
static double fp8_offk(const uint64_t *OFF) {
    if (OFF == FP8_4P) return 4; if (OFF == FP8_32P) return 32; if (OFF == FP8_128P) return 128;
    fp8_bfail("unknown offset", 0, 0); return 0;
}
#define FP8_CHECK(cond, what, x, y) do { fp8_bound_checks++; if (!(cond)) fp8_bfail(what, x, y); } while (0)
#endif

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
    FP8_B(r->b = a->b + b->b; r->u = 0; FP8_CHECK(r->b < FP8_LIMB_FIT, "add overflow", a->b, b->b));
}
// Same value, limbs left unnormalized (each limb < 2^53 when both inputs are normalized). Only for values that
// go straight into fp8_add / fp8_sub_off (which normalize); never into fp8_mul or a zero test.
FP8_INL void fp8_add_raw(fp8_t *r, const fp8_t *a, const fp8_t *b) {
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++) r->l[j] = _mm512_add_epi64(a->l[j], b->l[j]);
    FP8_B(r->b = a->b + b->b; r->u = (a->u > b->u ? a->u : b->u) + 1; FP8_CHECK(r->u <= 10, "limb growth", a->u, b->u);
          FP8_CHECK(r->b < FP8_LIMB_FIT, "add overflow", a->b, b->b));
}

FP8_INL void fp8_sub(fp8_t *r, const fp8_t *a, const fp8_t *b) {
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++)
        r->l[j] = _mm512_sub_epi64(_mm512_add_epi64(a->l[j], _mm512_set1_epi64(FP8_4P[j])), b->l[j]);
    fp8_normalize(r);
    FP8_B(FP8_CHECK(b->b <= 4, "sub: subtrahend >= 4p", b->b, 4); r->b = a->b + 4);
}

#ifdef FP8_MUL_NOINLINE
#define FP8_MULATTR static __attribute__((noinline, target("avx512f,avx512ifma")))
#else
#define FP8_MULATTR FP8_INL
#endif
#ifdef FP8_MUL_PSCAN   /* product scanning, 4 chains per column: measured 391 vs 376 cyc per theta_DBL */
// Product scanning: columns in order, Montgomery digit of column k (< 7) folded in as soon as the column is
// complete. Keeps ~24 vector registers live (a, b, the digits, one accumulator): no spills.
FP8_MULATTR void fp8_mul_impl(fp8_t *r, const fp8_t *a, const fp8_t *b, int norm) {
    FP8_B(FP8_CHECK(a->b < FP8_LIMB_FIT && b->b < FP8_LIMB_FIT && a->b * b->b < FP8_LIMB_FIT, "mul input", a->b, b->b);
          FP8_CHECK(!a->u && !b->u, "mul of a raw (unnormalized) input", a->u, b->u));
    const __m512i M = fp8_mask52(), K3 = _mm512_set1_epi64(3ULL << 12);
    __m512i A[FP8_LIMBS], B[FP8_LIMBS], m[FP8_LIMBS], carry = _mm512_setzero_si512();
    #pragma GCC unroll 8
    for (int i = 0; i < FP8_LIMBS; i++) { A[i] = a->l[i]; B[i] = b->l[i]; }
    #pragma GCC unroll 16
    for (int k = 0; k < 2 * FP8_LIMBS; k++) {
        // four independent chains per column (products do not depend on earlier columns), joined at the end
        __m512i c0 = _mm512_setzero_si512(), c1 = c0, c2 = c0, c3 = c0;
        int n = 0;
        #pragma GCC unroll 8
        for (int i = 0; i < FP8_LIMBS; i++) {
            int j = k - i;
            if (j >= 0 && j < FP8_LIMBS) { if (n++ & 1) c1 = _mm512_madd52lo_epu64(c1, A[i], B[j]); else c0 = _mm512_madd52lo_epu64(c0, A[i], B[j]); }
            int jh = k - 1 - i;
            if (jh >= 0 && jh < FP8_LIMBS) { if (n++ & 1) c3 = _mm512_madd52hi_epu64(c3, A[i], B[jh]); else c2 = _mm512_madd52hi_epu64(c2, A[i], B[jh]); }
        }
        __m512i acc = _mm512_add_epi64(_mm512_add_epi64(c0, c1), _mm512_add_epi64(c2, c3));
        if (k >= 6 && k - 6 < FP8_LIMBS) acc = _mm512_madd52lo_epu64(acc, m[k - 6], K3);
        if (k >= 7 && k - 7 < FP8_LIMBS) acc = _mm512_madd52hi_epu64(acc, m[k - 7], K3);
        acc = _mm512_add_epi64(acc, carry);
        if (k < FP8_LIMBS) {                         // Montgomery digit: low 52 bits of the column
            m[k] = acc;
            carry = _mm512_srli_epi64(acc, 52);
        } else if (k < 2 * FP8_LIMBS - 1 && norm) {
            r->l[k - FP8_LIMBS] = _mm512_and_si512(acc, M);
            carry = _mm512_srli_epi64(acc, 52);
        } else {
            r->l[k - FP8_LIMBS] = acc;
            carry = _mm512_setzero_si512();
        }
    }
    FP8_B(r->b = 2; r->u = norm ? 0 : 5);
}
#else
FP8_MULATTR void fp8_mul_impl(fp8_t *r, const fp8_t *a, const fp8_t *b, int norm) {
    FP8_B(FP8_CHECK(a->b < FP8_LIMB_FIT && b->b < FP8_LIMB_FIT && a->b * b->b < FP8_LIMB_FIT, "mul input", a->b, b->b);
          FP8_CHECK(!a->u && !b->u, "mul of a raw (unnormalized) input", a->u, b->u));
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
#ifndef FP8_REDC_SHIFTS
    // m * 3 * 2^324 split at the 52-bit boundary with IFMA: m * (3 << 12) at column i+6 (low 52 bits) and i+7 (high)
    const __m512i K3 = _mm512_set1_epi64(3ULL << 12); (void)M40;
    #pragma GCC unroll 8
    for (int i = 0; i < FP8_LIMBS; i++) {
        t[i + 1] = _mm512_add_epi64(t[i + 1], _mm512_srli_epi64(t[i], 52));
        // vpmadd52 reads only the low 52 bits of t[i], which is m: no mask needed
        t[i + 6] = _mm512_madd52lo_epu64(t[i + 6], t[i], K3);
        t[i + 7] = _mm512_madd52hi_epu64(t[i + 7], t[i], K3);
    }
#else
    #pragma GCC unroll 8
    for (int i = 0; i < FP8_LIMBS; i++) {
        t[i + 1] = _mm512_add_epi64(t[i + 1], _mm512_srli_epi64(t[i], 52));
        __m512i m = _mm512_and_si512(t[i], M);
        __m512i v = _mm512_add_epi64(m, _mm512_slli_epi64(m, 1));          // 3m < 2^54
        t[i + 6] = _mm512_add_epi64(t[i + 6], _mm512_slli_epi64(_mm512_and_si512(v, M40), 12));
        t[i + 7] = _mm512_add_epi64(t[i + 7], _mm512_srli_epi64(v, 40));
    }
#endif
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++) r->l[j] = t[FP8_LIMBS + j];
    if (norm) fp8_normalize(r);
    FP8_B(r->b = 2; r->u = norm ? 0 : 5);       // unnormalized limbs < 2^57
}
#endif
FP8_INL void fp8_mul(fp8_t *r, const fp8_t *a, const fp8_t *b) { fp8_mul_impl(r, a, b, 1); }
// product left with unnormalized limbs: only for results that go straight into add/sub_off
FP8_INL void fp8_mul_raw(fp8_t *r, const fp8_t *a, const fp8_t *b) { fp8_mul_impl(r, a, b, 0); }

FP8_INL void fp8_sqr(fp8_t *r, const fp8_t *a) { fp8_mul(r, a, a); }   // TODO: dedicated squaring

// r = a - b + OFF, OFF a multiple of p given in radix 2^52. Requires b < OFF. Output < a + OFF.
FP8_INL void fp8_sub_off(fp8_t *r, const fp8_t *a, const fp8_t *b, const uint64_t OFF[7]) {
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++)
        r->l[j] = _mm512_sub_epi64(_mm512_add_epi64(a->l[j], _mm512_set1_epi64(OFF[j])), b->l[j]);
    fp8_normalize(r);
    FP8_B(double k = fp8_offk(OFF); FP8_CHECK(b->b <= k, "sub_off: subtrahend >= offset", b->b, k); r->b = a->b + k; r->u = 0;
          FP8_CHECK(r->b < FP8_LIMB_FIT, "sub_off overflow", a->b, k));
}

// a - b + OFF with limbs left unnormalized (may be negative); inputs normalized. Same use restrictions as add_raw.
FP8_INL void fp8_sub_off_raw(fp8_t *r, const fp8_t *a, const fp8_t *b, const uint64_t OFF[7]) {
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++)
        r->l[j] = _mm512_sub_epi64(_mm512_add_epi64(a->l[j], _mm512_set1_epi64(OFF[j])), b->l[j]);
    FP8_B(double k = fp8_offk(OFF); FP8_CHECK(b->b <= k, "sub_off: subtrahend >= offset", b->b, k);
          r->b = a->b + k; r->u = (a->u > b->u ? a->u : b->u) + 2; FP8_CHECK(r->u <= 10, "limb growth", a->u, b->u));
}

// Lane mask of x == 0 (mod p), for 0 <= x < 64p. Conditionally subtracts 32p,16p,...,p, then tests all limbs zero.
#include "fp8_pmul.h"
static inline __attribute__((target("avx512f,avx512ifma"))) __mmask8 fp8_is_zero_mask(const fp8_t *x) {
    FP8_B(FP8_CHECK(x->b <= 64, "is_zero: input >= 64p", x->b, 64); FP8_CHECK(!x->u, "is_zero of raw input", 1, 0));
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
// Code size matters: a fully inlined theta doubling is ~10k instructions and runs front-end bound.
// Default: F_p^2 multiplications and squarings are real functions (F_p ops inlined inside them).
#ifndef FP8_F2_INLINE
#define FP8_F2ATTR static __attribute__((noinline, target("avx512f,avx512ifma")))
#else
#define FP8_F2ATTR FP8_INL
#endif
typedef struct { fp8_t re, im; } fp2_8_t;

FP8_INL void fp2_8_add(fp2_8_t *r, const fp2_8_t *a, const fp2_8_t *b) { fp8_add(&r->re, &a->re, &b->re); fp8_add(&r->im, &a->im, &b->im); }
FP8_INL void fp2_8_add_raw(fp2_8_t *r, const fp2_8_t *a, const fp2_8_t *b) { fp8_add_raw(&r->re, &a->re, &b->re); fp8_add_raw(&r->im, &a->im, &b->im); }
FP8_INL void fp2_8_sub_off(fp2_8_t *r, const fp2_8_t *a, const fp2_8_t *b, const uint64_t OFF[7]) {
    fp8_sub_off(&r->re, &a->re, &b->re, OFF); fp8_sub_off(&r->im, &a->im, &b->im, OFF);
}
// ---- Lazy reduction for F_p^2 products: double-width products combined before one Montgomery reduction ----
// pR and 2pR (p * 2^364) in 14 radix-2^52 columns, as offsets keeping the combined value positive.
static const uint64_t FP8_PR1[14] = {0,0,0,0,0,0,0, 0xfffffffffffffULL,0xfffffffffffffULL,0xfffffffffffffULL,
                                     0xfffffffffffffULL,0xfffffffffffffULL,0xfffffffffffffULL,0x2fffULL};
static const uint64_t FP8_PR2[14] = {0,0,0,0,0,0,0, 0xffffffffffffeULL,0xfffffffffffffULL,0xfffffffffffffULL,
                                     0xfffffffffffffULL,0xfffffffffffffULL,0xfffffffffffffULL,0x5fffULL};
FP8_INL void fp8_prod(__m512i t[14], const fp8_t *a, const fp8_t *b) {
    FP8_B(FP8_CHECK(a->b < FP8_LIMB_FIT && b->b < FP8_LIMB_FIT && a->b * b->b < FP8_LIMB_FIT, "prod input", a->b, b->b);
          FP8_CHECK(!a->u && !b->u, "prod of a raw input", a->u, b->u));
    #pragma GCC unroll 16
    for (int k = 0; k < 14; k++) t[k] = _mm512_setzero_si512();
    #pragma GCC unroll 8
    for (int i = 0; i < FP8_LIMBS; i++) {
        #pragma GCC unroll 8
        for (int j = 0; j < FP8_LIMBS; j++) {
            t[i + j]     = _mm512_madd52lo_epu64(t[i + j],     a->l[i], b->l[j]);
            t[i + j + 1] = _mm512_madd52hi_epu64(t[i + j + 1], a->l[i], b->l[j]);
        }
    }
}
// Montgomery reduction of signed, unnormalized columns (value must be >= 0 and < p * 2^364 * small)
FP8_INL void fp8_redc(fp8_t *r, __m512i t[14]) {
    const __m512i M = fp8_mask52(), M40 = _mm512_set1_epi64((1ULL << 40) - 1);
    #pragma GCC unroll 8
    for (int i = 0; i < FP8_LIMBS; i++) {
        t[i + 1] = _mm512_add_epi64(t[i + 1], _mm512_srai_epi64(t[i], 52));
        __m512i m = _mm512_and_si512(t[i], M);
        __m512i v = _mm512_add_epi64(m, _mm512_slli_epi64(m, 1));
        t[i + 6] = _mm512_add_epi64(t[i + 6], _mm512_slli_epi64(_mm512_and_si512(v, M40), 12));
        t[i + 7] = _mm512_add_epi64(t[i + 7], _mm512_srli_epi64(v, 40));
    }
    #pragma GCC unroll 8
    for (int j = 0; j < FP8_LIMBS; j++) r->l[j] = t[FP8_LIMBS + j];
    fp8_normalize(r);
}
// c = a*b in F_p^2 with 3 products and 2 reductions. Output re < 3p, im < 4p.
FP8_INL void fp2_8_mul_lazy_core(fp2_8_t *c, const fp2_8_t *a, const fp2_8_t *b, const fp8_t *sa, const fp8_t *sb) {
    __m512i t0[14], t1[14], t2[14];
    fp8_prod(t0, &a->re, &b->re);
    fp8_prod(t1, &a->im, &b->im);
    fp8_prod(t2, sa, sb);
    #pragma GCC unroll 16
    for (int k = 0; k < 14; k++) {
        __m512i d = _mm512_sub_epi64(t0[k], t1[k]);
        t2[k] = _mm512_add_epi64(_mm512_sub_epi64(t2[k], _mm512_add_epi64(t0[k], t1[k])), _mm512_set1_epi64(FP8_PR2[k]));
        t0[k] = _mm512_add_epi64(d, _mm512_set1_epi64(FP8_PR1[k]));
    }
    fp8_redc(&c->re, t0);
    fp8_redc(&c->im, t2);
    FP8_B(c->re.b = 3; c->re.u = 0; c->im.b = 4; c->im.u = 0);
}
#ifndef FP8_LAZY   /* lazy-reduction variant measured: no gain (450 vs 442 cyc per theta_DBL) */
// Karatsuba. Output components < 6p (re) and < 10p (im). Inputs: any values with a0+a1, b0+b1 < 2^340.
FP8_F2ATTR void fp2_8_mul(fp2_8_t *c, const fp2_8_t *a, const fp2_8_t *b) {
    fp8_t t0, t1, t2, sa, sb, u;
    fp8_mul_raw(&t0, &a->re, &b->re);
    fp8_mul_raw(&t1, &a->im, &b->im);
    fp8_add(&sa, &a->re, &a->im);
    fp8_add(&sb, &b->re, &b->im);
    fp8_mul_raw(&t2, &sa, &sb);
    fp8_sub_off(&c->re, &t0, &t1, FP8_4P);       // t1 < 2p
    fp8_sub_off_raw(&u, &t2, &t0, FP8_4P);       // t0 < 2p; u only feeds the next sub_off
    fp8_sub_off(&c->im, &u, &t1, FP8_4P);
}

// Same as fp2_8_mul with sb = b0 + b1 precomputed (b is a constant reused many times).
FP8_F2ATTR void fp2_8_mul_pre(fp2_8_t *c, const fp2_8_t *a, const fp2_8_t *b, const fp8_t *sb) {
    fp8_t t0, t1, t2, sa, u;
    fp8_mul_raw(&t0, &a->re, &b->re);
    fp8_mul_raw(&t1, &a->im, &b->im);
    fp8_add(&sa, &a->re, &a->im);
    fp8_mul_raw(&t2, &sa, sb);
    fp8_sub_off(&c->re, &t0, &t1, FP8_4P);
    fp8_sub_off_raw(&u, &t2, &t0, FP8_4P);
    fp8_sub_off(&c->im, &u, &t1, FP8_4P);
}
#else
// Karatsuba with lazy reduction. Output re < 3p, im < 4p. Inputs: a0+a1, b0+b1 within the mul precondition.
FP8_F2ATTR void fp2_8_mul(fp2_8_t *c, const fp2_8_t *a, const fp2_8_t *b) {
    fp8_t sa, sb;
    fp8_add(&sa, &a->re, &a->im);
    fp8_add(&sb, &b->re, &b->im);
    fp2_8_mul_lazy_core(c, a, b, &sa, &sb);
}
FP8_F2ATTR void fp2_8_mul_pre(fp2_8_t *c, const fp2_8_t *a, const fp2_8_t *b, const fp8_t *sb) {
    fp8_t sa;
    fp8_add(&sa, &a->re, &a->im);
    fp2_8_mul_lazy_core(c, a, b, &sa, sb);
}
#endif
// Raw-output variants (limbs unnormalized): only for results that go straight into a Hadamard transform.
FP8_F2ATTR void fp2_8_mul_pre_raw(fp2_8_t *c, const fp2_8_t *a, const fp2_8_t *b, const fp8_t *sb) {
    fp8_t t0, t1, t2, sa, u;
    fp8_mul_raw(&t0, &a->re, &b->re);
    fp8_mul_raw(&t1, &a->im, &b->im);
    fp8_add(&sa, &a->re, &a->im);
    fp8_mul_raw(&t2, &sa, sb);
    fp8_sub_off_raw(&c->re, &t0, &t1, FP8_4P);
    fp8_sub_off_raw(&u, &t2, &t0, FP8_4P);
    fp8_sub_off_raw(&c->im, &u, &t1, FP8_4P);
}
// (a0+a1)(a0-a1) and 2*a0*a1. Requires a1 < 128p. Output components < 2p.
FP8_F2ATTR void fp2_8_sqr(fp2_8_t *c, const fp2_8_t *a) {
    fp8_t s, d, e;
    fp8_add(&s, &a->re, &a->im);
    fp8_sub_off(&d, &a->re, &a->im, FP8_128P);
    fp8_add(&e, &a->re, &a->re);
    fp8_mul(&c->im, &e, &a->im);
    fp8_mul(&c->re, &s, &d);
}
FP8_F2ATTR void fp2_8_sqr_raw(fp2_8_t *c, const fp2_8_t *a) {
    fp8_t s, d, e;
    fp8_add(&s, &a->re, &a->im);
    fp8_sub_off(&d, &a->re, &a->im, FP8_128P);
    fp8_add(&e, &a->re, &a->re);
    fp8_mul_raw(&c->im, &e, &a->im);
    fp8_mul_raw(&c->re, &s, &d);
}

#endif
