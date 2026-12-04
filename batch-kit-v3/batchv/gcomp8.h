// 8-lane port of gluing_compute (verification mode, dual_codomain = false) and of the generic-structure setup.
// The index `pos` of compute_symmetric_element is data dependent: it is computed per lane and turned into masks.
#ifndef GCOMP8_H
#define GCOMP8_H
#include "glue_rest8.h"
#include "mont8.h"

typedef struct { fp2_8_t s00, s01, s10; } gsym8_t;
typedef struct { gsym8_t g1, g2, g3; fp2_8_t delta; } gsymb8_t;

C8 void f2sel(fp2_8_t *r, __mmask8 m, const fp2_8_t *a, const fp2_8_t *b) { fp2_8_select(r, m, a, b); }   // m ? b : a
C8 void f2cswap(fp2_8_t *a, fp2_8_t *b, __mmask8 m) { fp2_8_t t = *a; fp2_8_select(a, m, a, b); fp2_8_select(b, m, b, &t); }
// fp2_mul_by_i(x, y, ctl): ctl ? (-im, re) : (im, -re)
C8 void f2muli(fp2_8_t *x, const fp2_8_t *y, __mmask8 ctl) {
    fp8_t t0, t1; fp8_neg(&t0, &y->re); fp8_neg(&t1, &y->im);
    fp8_t re, im; fp8_select(&re, ctl, &y->im, &t1); fp8_select(&im, ctl, &t0, &y->re);
    x->re = re; x->im = im;
}
static inline __attribute__((target("avx512f,avx512ifma")))
void g8_symmetric(gsymb8_t *B, const ecp8_t *T1, const ecp8_t *T2) {
    fp2_8_t r1, r2, s1, s2, S1, S2, tmp1, tmp2;
    fp2_8_add(&r1, &T1->x, &T1->z); fp2_8_sub_off(&s1, &T1->x, &T1->z, FP8_32P);
    fp2_8_add(&r2, &T2->x, &T2->z); fp2_8_sub_off(&s2, &T2->x, &T2->z, FP8_32P);
    __mmask8 zm[6]; zm[0] = z8(&s1); zm[1] = z8(&r1); zm[2] = z8(&s2); zm[3] = z8(&r2);
    fp2_8_mul(&s2, &r1, &s2); f2muli(&r1, &s2, 0xff); fp2_8_mul(&r2, &r2, &s1);
    fp2_8_add(&S1, &r1, &r2); fp2_8_sub_off(&S2, &r1, &r2, FP8_32P);
    zm[4] = z8(&S1); zm[5] = z8(&S2);
    __mmask8 mlo = 0, p1 = 0, f1 = 0, f2 = 0, mhi = 0;
    for (int L = 0; L < 8; L++) {
        unsigned pos = 255; for (int k = 0; k < 6; k++) if (zm[k] >> L & 1) pos = k;
        if ((pos >> 1) == 0) mlo |= 1 << L;
        if (pos & 1) p1 |= 1 << L;
        if (pos == 0 || pos == 3 || pos == 4) f1 |= 1 << L;
        if (pos == 1 || pos == 2 || pos == 5) f2 |= 1 << L;
        if ((pos >> 1) == 2) mhi |= 1 << L;
    }
    f2sel(&tmp1, mlo, &T1->x, &T2->x); f2sel(&tmp2, mlo, &T1->z, &T2->z);
    fp2_8_sqr(&s1, &tmp1); fp2_8_sqr(&s2, &tmp2);
    fp2_8_sub_off(&B->delta, &s1, &s2, FP8_4P);
    fp2_8_add(&r1, &s1, &s2);
    fp2_8_mul(&r2, &tmp1, &tmp2); fp2_8_add(&r2, &r2, &r2);
    fp2_8_t nd, zero; fp8_zero(&zero.re); fp8_zero(&zero.im);
    fp8_neg(&B->g1.s00.re, &r1.re); fp8_neg(&B->g1.s00.im, &r1.im);
    B->g1.s01 = r2;
    fp8_neg(&B->g1.s10.re, &r2.re); fp8_neg(&B->g1.s10.im, &r2.im);
    B->g2.s00 = zero;
    fp8_neg(&nd.re, &B->delta.re); fp8_neg(&nd.im, &B->delta.im);
    f2sel(&B->g2.s01, p1, &nd, &B->delta);
    B->g2.s10 = B->g2.s01;
    f2cswap(&B->g1.s00, &B->g2.s00, mlo); f2cswap(&B->g1.s01, &B->g2.s01, mlo); f2cswap(&B->g1.s10, &B->g2.s10, mlo);
    f2muli(&B->g3.s00, &r2, f1); f2muli(&B->g3.s01, &r1, f2); f2muli(&B->g3.s10, &r1, f1);
    f2cswap(&B->g2.s00, &B->g3.s00, mhi); f2cswap(&B->g2.s01, &B->g3.s01, mhi); f2cswap(&B->g2.s10, &B->g3.s10, mhi);
}
#define FM fp2_8_mul
#define FA(r, a, b) fp2_8_add(r, a, b)
#define FS(r, a, b) fp2_8_sub_off(r, a, b, FP8_32P)
static inline __attribute__((target("avx512f,avx512ifma")))
void g8_basis(gmat8_t *M, const ecp8_t *K1P1, const ecp8_t *K2P1, const ecp8_t *K1P2, const ecp8_t *K2P2) {
    gsymb8_t B1, B2; fp2_8_t d12, t;
    g8_symmetric(&B1, K1P1, K2P1); g8_symmetric(&B2, K1P2, K2P2);
    FM(&d12, &B1.delta, &B2.delta);
    M->m[0][0] = d12;
    FM(&t, &B1.g1.s00, &B2.g1.s00); FA(&M->m[0][0], &M->m[0][0], &t);
    FM(&t, &B1.g2.s00, &B2.g2.s00); FA(&M->m[0][0], &M->m[0][0], &t);
    FM(&t, &B1.g3.s00, &B2.g3.s00); FS(&M->m[0][0], &M->m[0][0], &t);
    FM(&M->m[0][1], &B1.g1.s00, &B2.g1.s01); FM(&t, &B1.g2.s00, &B2.g2.s01); FA(&M->m[0][1], &M->m[0][1], &t);
    FM(&t, &B1.g3.s00, &B2.g3.s01); FS(&M->m[0][1], &M->m[0][1], &t);
    FM(&M->m[0][2], &B1.g1.s01, &B2.g1.s00); FM(&t, &B1.g2.s01, &B2.g2.s00); FA(&M->m[0][2], &M->m[0][2], &t);
    FM(&t, &B1.g3.s01, &B2.g3.s00); FS(&M->m[0][2], &M->m[0][2], &t);
    FM(&M->m[0][3], &B1.g1.s01, &B2.g1.s01); FM(&t, &B1.g2.s01, &B2.g2.s01); FA(&M->m[0][3], &M->m[0][3], &t);
    FM(&t, &B1.g3.s01, &B2.g3.s01); FS(&M->m[0][3], &M->m[0][3], &t);
    FM(&M->m[1][0], &B2.g2.s00, &M->m[0][0]); FM(&t, &B2.g2.s10, &M->m[0][1]); FA(&M->m[1][0], &M->m[1][0], &t);
    FM(&M->m[1][1], &B2.g2.s01, &M->m[0][0]); FM(&t, &B2.g2.s00, &M->m[0][1]); FS(&M->m[1][1], &M->m[1][1], &t);
    FM(&M->m[1][2], &B2.g2.s00, &M->m[0][2]); FM(&t, &B2.g2.s10, &M->m[0][3]); FA(&M->m[1][2], &M->m[1][2], &t);
    FM(&M->m[1][3], &B2.g2.s01, &M->m[0][2]); FM(&t, &B2.g2.s00, &M->m[0][3]); FS(&M->m[1][3], &M->m[1][3], &t);
    FM(&M->m[2][0], &B1.g1.s00, &M->m[0][0]); FM(&t, &B1.g1.s10, &M->m[0][2]); FA(&M->m[2][0], &M->m[2][0], &t);
    FM(&M->m[2][1], &B1.g1.s00, &M->m[0][1]); FM(&t, &B1.g1.s10, &M->m[0][3]); FA(&M->m[2][1], &M->m[2][1], &t);
    FM(&M->m[2][2], &B1.g1.s01, &M->m[0][0]); FM(&t, &B1.g1.s00, &M->m[0][2]); FS(&M->m[2][2], &M->m[2][2], &t);
    FM(&M->m[2][3], &B1.g1.s01, &M->m[0][1]); FM(&t, &B1.g1.s00, &M->m[0][3]); FS(&M->m[2][3], &M->m[2][3], &t);
    FM(&M->m[3][0], &B1.g1.s00, &M->m[1][0]); FM(&t, &B1.g1.s10, &M->m[1][2]); FA(&M->m[3][0], &M->m[3][0], &t);
    FM(&M->m[3][1], &B1.g1.s00, &M->m[1][1]); FM(&t, &B1.g1.s10, &M->m[1][3]); FA(&M->m[3][1], &M->m[3][1], &t);
    FM(&M->m[3][2], &B1.g1.s01, &M->m[1][0]); FM(&t, &B1.g1.s00, &M->m[1][2]); FS(&M->m[3][2], &M->m[3][2], &t);
    FM(&M->m[3][3], &B1.g1.s01, &M->m[1][1]); FM(&t, &B1.g1.s00, &M->m[1][3]); FS(&M->m[3][3], &M->m[3][3], &t);
    for (int i = 0; i < 4; i++) { FM(&M->m[0][i], &M->m[0][i], &d12); FM(&M->m[1][i], &M->m[1][i], &B1.delta); FM(&M->m[2][i], &M->m[2][i], &B2.delta); }
}
// ec_is_equal as a lane mask
C8 __mmask8 e8_is_equal(const ecp8_t *P, const ecp8_t *Q) {
    __mmask8 lz = z8(&P->z), rz = z8(&Q->z); fp2_8_t t0, t1, d;
    fp2_8_mul(&t0, &P->x, &Q->z); fp2_8_mul(&t1, &P->z, &Q->x); fp2_8_sub_off(&d, &t0, &t1, FP8_32P);
    return (lz & rz) | ((__mmask8)~lz & (__mmask8)~rz & z8(&d));
}
typedef struct { gmat8_t M; theta8_t iK1, iK2, codomain; } gcomp8_t;
// gluing_compute(out, E12, K1_8 = (K1P1, K1P2), K2_8 = (K2P1, K2P2), 0, verify = 1). Returns failing lanes.
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 g8_compute(gcomp8_t *o, const ecp8_t *A24_1, const fp2_8_t *A1, const fp2_8_t *C1, const ecp8_t *A24_2,
                    const fp2_8_t *A2, const fp2_8_t *C2, const ecp8_t *K1P1, const ecp8_t *K1P2, const ecp8_t *K2P1,
                    const ecp8_t *K2P2) {
    ecp8_t a1, a2, b1, b2, c1, c2, d1, d2;          // K1_4, K2_4, K1_2, K2_2
    e8_xDBL_A24n(&a1, K1P1, A24_1); e8_xDBL_A24n(&a2, K1P2, A24_2);
    e8_xDBL_A24n(&b1, K2P1, A24_1); e8_xDBL_A24n(&b2, K2P2, A24_2);
    e8_xDBL_A24n(&c1, &a1, A24_1); e8_xDBL_A24n(&c2, &a2, A24_2);
    e8_xDBL_A24n(&d1, &b1, A24_1); e8_xDBL_A24n(&d2, &b2, A24_2);
    __mmask8 ok = e8_is_two_torsion(&c1, A1, C1) & e8_is_two_torsion(&c2, A2, C2) &
                  e8_is_two_torsion(&d1, A1, C1) & e8_is_two_torsion(&d2, A2, C2);
    __mmask8 bad = (__mmask8)~ok | e8_is_equal(&c1, &d1) | e8_is_equal(&c2, &d2);
    g8_basis(&o->M, &a1, &b1, &a2, &b2);
    theta8_t n1, n2, TT1, TT2;
    FM(&n1.x, &K1P1->x, &K1P2->x); FM(&n1.y, &K1P1->x, &K1P2->z); FM(&n1.z, &K1P2->x, &K1P1->z); FM(&n1.t, &K1P1->z, &K1P2->z);
    FM(&n2.x, &K2P1->x, &K2P2->x); FM(&n2.y, &K2P1->x, &K2P2->z); FM(&n2.z, &K2P2->x, &K2P1->z); FM(&n2.t, &K2P1->z, &K2P2->z);
    g8_change(&TT1, &o->M, &n1, 1); g8_change(&TT2, &o->M, &n2, 1);
    { theta8_t a = TT1; t8_to_squared(&TT1, &a); a = TT2; t8_to_squared(&TT2, &a); }
    bad |= (__mmask8)~(z8(&TT1.t) & z8(&TT2.t));
    bad |= z8(&TT1.x) | z8(&TT2.x) | z8(&TT1.y) | z8(&TT2.z) | z8(&TT1.z);
    theta8_t cod, idn; fp2_8_t zero; fp8_zero(&zero.re); fp8_zero(&zero.im);
    FM(&cod.x, &TT1.x, &TT2.x); FM(&cod.y, &TT1.y, &TT2.x); FM(&cod.z, &TT1.x, &TT2.z); cod.t = zero;
    FM(&idn.x, &TT1.y, &TT2.z); idn.y = cod.z; idn.z = cod.y; idn.t = zero;
    FM(&o->iK1.x, &TT1.z, &idn.z); FM(&o->iK1.z, &TT1.x, &idn.x); o->iK1.y = o->iK1.x; o->iK1.t = o->iK1.z;
    FM(&o->iK2.x, &TT2.y, &idn.y); FM(&o->iK2.y, &TT2.x, &idn.x); o->iK2.z = o->iK2.x; o->iK2.t = o->iK2.y;
    theta8_hadamard(&o->codomain, &cod, FP8_32P);
    return bad;
}
#undef FM
#undef FA
#undef FS
#endif
