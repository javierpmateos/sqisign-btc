// 8-lane field inversion (Fermat) and the field-heavy parts of ec_theta_to_montgomery, splitting and the kernel
// normalisation of the gluing. Data-dependent selections (largest coefficient) stay scalar, on canonical values.
#ifndef MONT8_H
#define MONT8_H
#include "../basis/basis8.h"
#include "../chain/chain8.h"

// a^(p-2) = (a^((p-3)/4))^4 * a
static inline __attribute__((target("avx512f,avx512ifma"))) void fp8_inv(fp8_t *r, const fp8_t *a) {
    fp8_t e; fp8_exp3div4(&e, a); fp8_mul(&e, &e, &e); fp8_mul(&e, &e, &e); fp8_mul(r, &e, a);
}
static inline __attribute__((target("avx512f,avx512ifma"))) void fp2_8_inv(fp2_8_t *r, const fp2_8_t *a) {
    fp8_t n, t, i;
    fp8_mul(&n, &a->re, &a->re); fp8_mul(&t, &a->im, &a->im); fp8_add(&n, &n, &t);
    fp8_inv(&i, &n);
    fp8_t re = a->re, im = a->im;
    fp8_mul(&r->re, &re, &i); fp8_mul(&t, &im, &i); fp8_neg(&r->im, &t);
}
static inline __attribute__((target("avx512f,avx512ifma"))) void fp2_8_batch_inv(fp2_8_t *x, int n) {
    fp2_8_t pre[8], inv, t;
    pre[0] = x[0];
    for (int k = 1; k < n; k++) fp2_8_mul(&pre[k], &pre[k - 1], &x[k]);
    fp2_8_inv(&inv, &pre[n - 1]);
    for (int k = n - 1; k > 0; k--) {
        fp2_8_mul(&t, &inv, &pre[k - 1]);        // 1/x_k
        fp2_8_mul(&inv, &inv, &x[k]);            // 1/(x_0..x_{k-1})
        x[k] = t;
    }
    x[0] = inv;
}
// mont = (2(x^4 + z^4) : x^4 - z^4)
C8 void m8_coef(ecp8_t *mont, const fp2_8_t *x, const fp2_8_t *z) {
    fp2_8_t xx, zz;
    fp2_8_sqr(&xx, x); fp2_8_sqr(&zz, z); fp2_8_sqr(&xx, &xx); fp2_8_sqr(&zz, &zz);
    fp2_8_add(&mont->x, &xx, &zz); fp2_8_sub_off(&mont->z, &xx, &zz, FP8_4P); fp2_8_add(&mont->x, &mont->x, &mont->x);
}
C8 void fp2_8_mul_i(fp2_8_t *r, const fp2_8_t *a) { fp8_t re; fp8_neg(&re, &a->im); r->im = a->re; r->re = re; }
// The three Montgomery coefficients A1, A2, A3 of ec_theta_to_montgomery(th). Returns lanes where one is undefined.
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 m8_theta_to_mont(fp2_8_t A[3], const fp2_8_t *x, const fp2_8_t *z) {
    ecp8_t m1, m2, m3; fp2_8_t ia, ib, a2, b2, a3, b3, den[3];
    fp2_8_mul_i(&ia, x); fp2_8_mul_i(&ib, z);
    m8_coef(&m1, x, z);
    fp2_8_add(&a2, x, z); fp2_8_sub_off(&b2, x, z, FP8_32P); m8_coef(&m2, &a2, &b2);
    fp2_8_add(&a3, &ia, z); fp2_8_add(&b3, x, &ib); m8_coef(&m3, &a3, &b3);
    den[0] = m1.z; den[1] = m2.z; den[2] = m3.z;
    __mmask8 bad = z8(&den[0]) | z8(&den[1]) | z8(&den[2]);
    fp2_8_batch_inv(den, 3);
    fp2_8_mul(&A[0], &m1.x, &den[0]); fp2_8_mul(&A[1], &m2.x, &den[1]); fp2_8_mul(&A[2], &m3.x, &den[2]);
    return bad;
}
// splitting_to_elliptic_product(E34, NULL, dual, NULL, 0, -1) up to the coefficients of E1
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 m8_split(fp2_8_t A[3], const struct8_t *S) {
    theta8_t d; fp2_8_t tmp;
    d.t = S->inv_dual.z; d.z = S->inv_dual.t;
    fp2_8_mul(&tmp, &S->dbl_data.x, &S->dbl_data.t);
    fp2_8_mul(&d.x, &tmp, &S->dbl_data.y);
    fp2_8_mul(&d.y, &tmp, &S->dbl_data.z);
    theta8_t P;                                   // change of coordinates to the product theta structure
    fp2_8_add(&P.x, &d.x, &d.z); fp2_8_add(&P.y, &d.y, &d.t);
    fp2_8_sub_off(&P.z, &d.y, &d.t, FP8_32P); fp2_8_sub_off(&P.t, &d.x, &d.z, FP8_32P);
    __mmask8 bad = z8(&P.x) | z8(&P.y) | z8(&P.z) | z8(&P.t);
    fp2_8_t t1, t2, df;                           // product theta point: x t == y z
    fp2_8_mul(&t1, &P.x, &P.t); fp2_8_mul(&t2, &P.y, &P.z); fp2_8_sub_off(&df, &t1, &t2, FP8_32P);
    bad |= (__mmask8)~z8(&df);
    fp2_8_t xx, zz;                               // valid theta null point check on P2 = (x : y)
    fp2_8_sqr(&xx, &P.x); fp2_8_sqr(&zz, &P.y); fp2_8_sqr(&xx, &xx); fp2_8_sqr(&zz, &zz);
    fp2_8_sub_off(&df, &xx, &zz, FP8_4P);
    bad |= z8(&df);                               // x, y non-zero already checked
    fp8_t one; fp8_const(&one, B8_ONE);           // P.z < 42p: bring it below 2p (same value) before the formulas
    fp8_mul(&P.z.re, &P.z.re, &one); fp8_mul(&P.z.im, &P.z.im, &one);
    bad |= m8_theta_to_mont(A, &P.x, &P.z);       // E1 from P1 = (x : z)
    return bad;
}
#endif
