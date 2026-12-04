// 8-lane port of ec_curve_to_basis_2f_from_hint (Round 3, p324_3) for curves with C = 1 and A != 0 and a
// non-zero hint_P (all 600 calls of 200 real verifications). Same formulas; field values identical.
#ifndef BASIS8_H
#define BASIS8_H
#include "../chain1d/chain1d8.h"
#include "basis_consts.h"

#define B8 static inline __attribute__((always_inline, target("avx512f,avx512ifma")))

B8 void fp8_const(fp8_t *r, const uint64_t c[7]) { for (int j = 0; j < 7; j++) r->l[j] = _mm512_set1_epi64(c[j]); FP8_B(r->b = 1; r->u = 0); }
B8 void fp8_zero(fp8_t *r) { for (int j = 0; j < 7; j++) r->l[j] = _mm512_setzero_si512(); FP8_B(r->b = 0; r->u = 0); }
B8 void fp8_neg(fp8_t *r, const fp8_t *a) { fp8_t z; fp8_zero(&z); fp8_sub_off(r, &z, a, FP8_32P); }   // a < 32p
B8 void fp2_8_neg(fp2_8_t *r, const fp2_8_t *a) { fp8_neg(&r->re, &a->re); fp8_neg(&r->im, &a->im); }
B8 void fp2_8_select(fp2_8_t *r, __mmask8 m, const fp2_8_t *a, const fp2_8_t *b) {  // r = m ? b : a
    for (int j = 0; j < 7; j++) {
        r->re.l[j] = _mm512_mask_mov_epi64(a->re.l[j], m, b->re.l[j]);
        r->im.l[j] = _mm512_mask_mov_epi64(a->im.l[j], m, b->im.l[j]);
    }
    FP8_B(r->re.b = a->re.b > b->re.b ? a->re.b : b->re.b; r->im.b = a->im.b > b->im.b ? a->im.b : b->im.b; r->re.u = a->re.u | b->re.u; r->im.u = a->im.u | b->im.u);
}
B8 void fp8_select(fp8_t *r, __mmask8 m, const fp8_t *a, const fp8_t *b) {
    for (int j = 0; j < 7; j++) r->l[j] = _mm512_mask_mov_epi64(a->l[j], m, b->l[j]);
    FP8_B(r->b = a->b > b->b ? a->b : b->b; r->u = a->u | b->u);
}
B8 void fp8_sqrn(fp8_t *r, const fp8_t *a, int n) { *r = *a; while (n--) fp8_mul(r, r, r); }

// a^((p-3)/4) = a^(3*2^322 - 1) = M * (M*a)^2 with M = a^(2^322 - 1)
static inline __attribute__((target("avx512f,avx512ifma"))) void fp8_exp3div4(fp8_t *r, const fp8_t *a) {
    fp8_t y[9], t;        // y[k] = a^(2^(2^k) - 1)
    y[0] = *a;
    for (int k = 1; k <= 8; k++) { fp8_sqrn(&t, &y[k - 1], 1 << (k - 1)); fp8_mul(&y[k], &t, &y[k - 1]); }
    fp8_sqrn(&t, &y[8], 64); fp8_mul(&t, &t, &y[6]);     // 2^320 - 1
    fp8_sqrn(&t, &t, 2);     fp8_mul(&t, &t, &y[1]);     // 2^322 - 1 = M
    fp8_t u; fp8_mul(&u, &t, a); fp8_mul(&u, &u, &u);     // (M a)^2 = a^(2^323)
    fp8_mul(r, &u, &t);
}
// fp2_sqrt of the reference (Aardal et al.), same root selection
static inline __attribute__((target("avx512f,avx512ifma"))) void fp2_8_sqrt(fp2_8_t *a) {
    fp8_t x0, x1, t0, t1, e;
    fp8_mul(&x0, &a->re, &a->re); fp8_mul(&x1, &a->im, &a->im); fp8_add(&x0, &x0, &x1);
    fp8_exp3div4(&e, &x0); fp8_mul(&x0, &e, &x0);                 // fp_sqrt
    fp8_select(&x0, fp8_is_zero_mask(&a->im), &x0, &a->re);
    fp8_add(&x0, &x0, &a->re);
    { fp8_t one; fp8_const(&one, B8_ONE); fp8_mul(&x0, &x0, &one); }   // same value, now < 2p
    fp8_add(&t0, &x0, &x0);
    fp8_exp3div4(&x1, &t0);
    fp8_mul(&x0, &x0, &x1);
    fp8_mul(&x1, &x1, &a->im);
    fp8_add(&t1, &x0, &x0); fp8_mul(&t1, &t1, &t1);
    fp8_sub_off(&t0, &t0, &t1, FP8_4P);
    __mmask8 f = fp8_is_zero_mask(&t0);
    fp8_neg(&t1, &x0);
    fp8_select(&a->re, f, &x1, &x0);       // f ? x0 : x1
    fp8_select(&a->im, f, &t1, &x1);       // f ? x1 : -x0
}

// difference_point with C = 1 (multiplications by C = 1 dropped; values unchanged)
static inline __attribute__((target("avx512f,avx512ifma")))
void b8_difference(ecp8_t *PmQ, const ecp8_t *P, const ecp8_t *Q, const fp2_8_t *A) {
    fp2_8_t Bxx, Bxz, Bzz, t0, t1;
    fp2_8_mul(&t0, &P->x, &Q->x);
    fp2_8_mul(&t1, &P->z, &Q->z);
    fp2_8_sub_off(&Bxx, &t0, &t1, FP8_32P); fp2_8_sqr(&Bxx, &Bxx);
    fp2_8_add(&Bxz, &t0, &t1);
    fp2_8_mul(&t0, &P->x, &Q->z);
    fp2_8_mul(&t1, &P->z, &Q->x);
    fp2_8_add(&Bzz, &t0, &t1);
    fp2_8_mul(&Bxz, &Bxz, &Bzz);
    fp2_8_sub_off(&Bzz, &t0, &t1, FP8_32P); fp2_8_sqr(&Bzz, &Bzz);
    fp2_8_mul(&t0, &t0, &t1); fp2_8_mul(&t0, &t0, A); fp2_8_add(&t0, &t0, &t0);
    fp2_8_add(&Bxz, &Bxz, &t0);
    t0.re = Bzz.re; fp8_neg(&t0.im, &Bzz.im);                     // conj(Bzz) (C * conj(C) = 1)
    fp2_8_mul(&Bxx, &Bxx, &t0); fp2_8_mul(&Bxz, &Bxz, &t0); fp2_8_mul(&Bzz, &Bzz, &t0);
    fp2_8_sqr(&t0, &Bxz);
    fp2_8_mul(&t1, &Bxx, &Bzz);
    fp2_8_sub_off(&t0, &t0, &t1, FP8_32P);
    fp2_8_sqrt(&t0);
    fp2_8_sub_off(&PmQ->x, &Bxz, &t0, FP8_32P);
    PmQ->z = Bzz;
}

// xMUL(P, 3) of the reference (2-bit ladder from (1:0)), A24 normalized
B8 void b8_mul3(ecp8_t *R, const ecp8_t *P, const fp2_8_t *A24x) {
    ecp8_t R0, R1 = *P;
    fp8_const(&R0.x.re, B8_ONE); fp8_zero(&R0.x.im); fp8_zero(&R0.z.re); fp8_zero(&R0.z.im);
    ecp8_t t = R0; R0 = R1; R1 = t;                                  // bit 1: swap
    e8_xDBLADD(&R0, &R1, &R0, &R1, P, A24x);
    e8_xDBLADD(&R0, &R1, &R0, &R1, P, A24x);                         // bit 1: no swap
    *R = R1;                                                         // final swap: result is R1
}

typedef struct { ecp8_t P, Q, PmQ; } basis8_t;
// A per lane; hintA mask (bit 0 of hint), hintP per lane (1..127); f common. Returns lanes needing the scalar
// fallback (A = 0 or hint_P = 0).
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 basis8_from_hint(basis8_t *out, const fp2_8_t *A, __mmask8 hintA, const uint8_t hintP[8], int f) {
    __mmask8 fallback = z8(A);
    fp2_8_t A24x, one2, n2; fp8_t two, inv4, r2, nraw;
    fp8_const(&two, B8_TWO); fp8_const(&inv4, B8_INV4); fp8_const(&r2, B8_R2);
    fp8_add(&A24x.re, &A->re, &two); A24x.im = A->im;
    fp8_mul(&A24x.re, &A24x.re, &inv4); fp8_mul(&A24x.im, &A24x.im, &inv4);     // (A + 2) / 4
    uint64_t nv[8]; for (int L = 0; L < 8; L++) { nv[L] = hintP[L]; if (!hintP[L]) fallback |= 1 << L; }
    fp8_zero(&nraw); nraw.l[0] = _mm512_loadu_si512(nv); FP8_B(nraw.b = 1; nraw.u = 0);
    fp8_t n; fp8_mul(&n, &nraw, &r2);                                             // n in Montgomery form
    fp8_const(&one2.re, B8_ONE); fp8_zero(&one2.im);
    n2.re = n; fp8_zero(&n2.im);
    // hint_A = 0: P = (n A : 1), Q = (-(A + n A) : 1)
    ecp8_t P0, Q0, P1, Q1;
    fp2_8_mul(&P0.x, A, &n2); P0.z = one2;
    fp2_8_add(&Q0.x, A, &P0.x); fp2_8_neg(&Q0.x, &Q0.x); Q0.z = one2;
    // hint_A = 1: P = (-A : 1 + n i), Q = (-(A (1 + n i) - A) : 1 + n i)
    P1.z.re = one2.re; P1.z.im = n;
    fp2_8_neg(&P1.x, A);
    fp2_8_mul(&Q1.x, A, &P1.z); fp2_8_sub_off(&Q1.x, A, &Q1.x, FP8_32P); Q1.z = P1.z;   // -(A Pz + (-A))
    ecp8_t P, Q;
    fp2_8_select(&P.x, hintA, &P0.x, &P1.x); fp2_8_select(&P.z, hintA, &P0.z, &P1.z);
    fp2_8_select(&Q.x, hintA, &Q0.x, &Q1.x); fp2_8_select(&Q.z, hintA, &Q0.z, &Q1.z);
    ecp8_t A24 = {A24x, one2};
    b8_mul3(&P, &P, &A24x); b8_mul3(&Q, &Q, &A24x);
    fp8_t sA24; fp8_add(&sA24, &A24x.re, &A24x.im);
    for (int i = 0; i < 324 - f; i++) { e8_xDBL_A24n_pre(&P, &P, &A24, &sA24); e8_xDBL_A24n_pre(&Q, &Q, &A24, &sA24); }
    out->P = P; out->PmQ = Q;
    b8_difference(&out->Q, &P, &Q, A);
    return fallback;
}
#endif
