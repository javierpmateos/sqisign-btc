// 8-lane port of the challenge stage of Round-3 verification: 3-point ladder (P + [c]Q) and the 2^130 chain of
// 4-isogenies (iso_isogeny_2chain_with_strategy), with the reference formulas. Coordinates stay < 10p.
#ifndef CHAIN1D8_H
#define CHAIN1D8_H
#include "../fp8/theta8.h"

#ifndef ECP8_DEFINED
#define ECP8_DEFINED
typedef struct { fp2_8_t x, z; } ecp8_t;
#endif
#define C8 static inline __attribute__((always_inline, target("avx512f,avx512ifma")))

C8 __mmask8 z8(const fp2_8_t *a) { return fp8_is_zero_mask(&a->re) & fp8_is_zero_mask(&a->im); }

// ec_xDBLADD with normalized A24 (A24.z = 1): R = 2P, S = P + Q, PQ = P - Q
C8 void e8_xDBLADD(ecp8_t *R, ecp8_t *S, const ecp8_t *P, const ecp8_t *Q, const ecp8_t *PQ, const fp2_8_t *A24x) {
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
    fp2_8_mul(&Sx, A24x, &t2);
    fp2_8_sub_off(&Sz, &t0, &t1, FP8_32P);
    fp2_8_add(&Rz, &Rz, &Sx);
    fp2_8_add(&Sx, &t0, &t1);
    fp2_8_mul(&Rz, &Rz, &t2);
    fp2_8_sqr(&Sz, &Sz);
    fp2_8_sqr(&Sx, &Sx);
    fp2_8_mul(&Sz, &Sz, &PQ->x);
    fp2_8_mul(&Sx, &Sx, &PQ->z);
    R->x = Rx; R->z = Rz; S->x = Sx; S->z = Sz;
}
C8 void e8_xDBLADD_pre(ecp8_t *R, ecp8_t *S, const ecp8_t *P, const ecp8_t *Q, const ecp8_t *PQ, const fp2_8_t *A24x,
                       const fp8_t *sA24) {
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
    fp2_8_mul(&Sz, &Sz, &PQ->x);
    fp2_8_mul(&Sx, &Sx, &PQ->z);
    R->x = Rx; R->z = Rz; S->x = Sx; S->z = Sz;
}

C8 void fp8_blend(fp8_t *a, __mmask8 m, const fp8_t *b) {
    for (int j = 0; j < FP8_LIMBS; j++) a->l[j] = _mm512_mask_mov_epi64(a->l[j], m, b->l[j]);
    FP8_B(if (b->b > a->b) a->b = b->b; a->u |= b->u);
}
C8 void e8_cswap(ecp8_t *a, ecp8_t *b, __mmask8 m) {
    ecp8_t t = *a;
    fp8_blend(&a->x.re, m, &b->x.re); fp8_blend(&a->x.im, m, &b->x.im);
    fp8_blend(&a->z.re, m, &b->z.re); fp8_blend(&a->z.im, m, &b->z.im);
    fp8_blend(&b->x.re, m, &t.x.re); fp8_blend(&b->x.im, m, &t.x.im);
    fp8_blend(&b->z.re, m, &t.z.re); fp8_blend(&b->z.im, m, &t.z.im);
}

// R = P + [m]Q per lane; m[L] = 128-bit scalar of lane L (two 64-bit words). Returns lanes failing the checks
// (PQ with a zero coordinate). A24 normalization is checked by the caller's data (z = 1 in every lane).
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 e8_ladder3pt(ecp8_t *R, const uint64_t m[8][2], const ecp8_t *P, const ecp8_t *Q, const ecp8_t *PQ,
                      const fp2_8_t *A24x) {
    __mmask8 bad = z8(&PQ->x) | z8(&PQ->z);
    ecp8_t X0 = *Q, X1 = *P, X2 = *PQ;
    fp8_t sA24; fp8_add(&sA24, &A24x->re, &A24x->im);
    for (int b = 0; b < 128; b++) {
        __mmask8 zero = 0;
        for (int L = 0; L < 8; L++) zero |= (__mmask8)((((m[L][b >> 6] >> (b & 63)) & 1) == 0) << L);
        e8_cswap(&X1, &X2, zero);
        e8_xDBLADD_pre(&X0, &X1, &X0, &X1, &X2, A24x, &sA24);
        e8_cswap(&X1, &X2, zero);
    }
    *R = X1;
    return bad;
}

// ec_xDBL_A24, A24 not normalized: (A+2C : 4C)
C8 void e8_xDBL_A24(ecp8_t *Q, const ecp8_t *P, const ecp8_t *A24) {
    fp2_8_t t0, t1, t2;
    fp2_8_add(&t0, &P->x, &P->z); fp2_8_sqr(&t0, &t0);
    fp2_8_sub_off(&t1, &P->x, &P->z, FP8_32P); fp2_8_sqr(&t1, &t1);
    fp2_8_sub_off(&t2, &t0, &t1, FP8_4P);
    fp2_8_mul(&t1, &t1, &A24->z);
    fp2_8_mul(&Q->x, &t0, &t1);
    fp2_8_mul(&t0, &t2, &A24->x);
    fp2_8_add(&t0, &t0, &t1);
    fp2_8_mul(&Q->z, &t0, &t2);
}
// same, A24 normalized (no multiplication by A24.z), as ec_is_four_torsion does
C8 void e8_xDBL_A24n(ecp8_t *Q, const ecp8_t *P, const ecp8_t *A24) {
    fp2_8_t t0, t1, t2;
    fp2_8_add(&t0, &P->x, &P->z); fp2_8_sqr(&t0, &t0);
    fp2_8_sub_off(&t1, &P->x, &P->z, FP8_32P); fp2_8_sqr(&t1, &t1);
    fp2_8_sub_off(&t2, &t0, &t1, FP8_4P);
    fp2_8_mul(&Q->x, &t0, &t1);
    fp2_8_mul(&t0, &t2, &A24->x);
    fp2_8_add(&t0, &t0, &t1);
    fp2_8_mul(&Q->z, &t0, &t2);
}
C8 void e8_xDBL_A24n_pre(ecp8_t *Q, const ecp8_t *P, const ecp8_t *A24, const fp8_t *sA24) {
    fp2_8_t t0, t1, t2;
    fp2_8_add(&t0, &P->x, &P->z); fp2_8_sqr(&t0, &t0);
    fp2_8_sub_off(&t1, &P->x, &P->z, FP8_32P); fp2_8_sqr(&t1, &t1);
    fp2_8_sub_off(&t2, &t0, &t1, FP8_4P);
    fp2_8_mul(&Q->x, &t0, &t1);
    fp2_8_mul_pre(&t0, &t2, &A24->x, sA24);
    fp2_8_add(&t0, &t0, &t1);
    fp2_8_mul(&Q->z, &t0, &t2);
}

typedef struct { fp2_8_t K[3]; } kps8_t;
C8 void e8_xisog4(kps8_t *k, ecp8_t *B, const ecp8_t *P) {
    fp2_8_t t1, t2, t3, t4;
    fp2_8_sqr(&t1, &P->x); fp2_8_sqr(&t2, &P->z);
    fp2_8_add(&t3, &t2, &t1);
    fp2_8_sub_off(&t4, &t2, &t1, FP8_4P);
    fp2_8_mul(&B->x, &t3, &t4);
    fp2_8_sqr(&B->z, &t2);
    fp2_8_add(&k->K[2], &P->x, &P->z);
    fp2_8_sub_off(&k->K[1], &P->x, &P->z, FP8_32P);
    fp2_8_add(&t2, &t2, &t2);
    fp2_8_add(&k->K[0], &t2, &t2);
}
C8 void e8_xeval4(ecp8_t *R, const ecp8_t *Q, const kps8_t *k) {
    fp2_8_t t0, t1, Rx, Rz;
    fp2_8_add(&t0, &Q->x, &Q->z);
    fp2_8_sub_off(&t1, &Q->x, &Q->z, FP8_32P);
    fp2_8_mul(&Rx, &t0, &k->K[1]);
    fp2_8_mul(&Rz, &t1, &k->K[2]);
    fp2_8_mul(&t0, &t0, &t1);
    fp2_8_mul(&t0, &t0, &k->K[0]);
    fp2_8_add(&t1, &Rx, &Rz);
    fp2_8_sub_off(&Rz, &Rx, &Rz, FP8_32P);
    fp2_8_sqr(&t1, &t1);
    fp2_8_sqr(&Rz, &Rz);
    fp2_8_add(&Rx, &t0, &t1);
    fp2_8_sub_off(&t0, &t0, &Rz, FP8_4P);
    fp2_8_mul(&R->x, &Rx, &t1);
    fp2_8_mul(&R->z, &Rz, &t0);
}

// ec_is_two_torsion(P) with curve (A : C); mask of lanes where it holds
C8 __mmask8 e8_is_two_torsion(const ecp8_t *P, const fp2_8_t *A, const fp2_8_t *C) {
    fp2_8_t t0, t1, t2;
    fp2_8_add(&t0, &P->x, &P->z); fp2_8_sqr(&t0, &t0);
    fp2_8_sub_off(&t1, &P->x, &P->z, FP8_32P); fp2_8_sqr(&t1, &t1);
    fp2_8_sub_off(&t2, &t0, &t1, FP8_4P);
    fp2_8_add(&t1, &t0, &t1);
    fp2_8_mul(&t2, &t2, A);
    fp2_8_mul(&t1, &t1, C);
    fp2_8_add(&t1, &t1, &t1);
    fp2_8_add(&t0, &t1, &t2);
    return (__mmask8)~z8(&P->z) & (z8(&P->x) | z8(&t0));
}

// The chain loop of iso_isogeny_2chain_with_strategy (without the final normalization). In: normalized A24
// (z = 1), curve (A : C) for the first-step check, kernel. Out: A24 and the last 4-torsion point. Returns
// lanes failing the checks. Counters optional.
typedef struct { unsigned long dbl, isog, eval; } c1_cnt_t;
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 chain1d8(ecp8_t *A24, ecp8_t *last, const fp2_8_t *A, const fp2_8_t *C, const ecp8_t *kernel, int len,
                  c1_cnt_t *cnt) {
    ecp8_t splits[16]; uint16_t todo[16]; int current = 0; __mmask8 bad = 0;
    splits[0] = *kernel; todo[0] = len;
    for (int j = 0; j < len / 2 - 1; ++j) {
        while (todo[current] != 2) {
            ++current;
            splits[current] = splits[current - 1];
            unsigned nd = todo[current - 1] / 4 * 2 + todo[current - 1] % 2;
            todo[current] = todo[current - 1] - nd;
            if (cnt) cnt->dbl += nd;
            while (nd--) e8_xDBL_A24(&splits[current], &splits[current], A24);
        }
        if (j == 0) {
            ecp8_t T;
            e8_xDBL_A24n(&T, &splits[current], A24);
            bad |= (__mmask8)~e8_is_two_torsion(&T, A, C);
            e8_xDBL_A24(&T, &splits[current], A24);
            bad |= z8(&T.x);
        }
        kps8_t k;
        e8_xisog4(&k, A24, &splits[current]);
        if (cnt) { cnt->isog++; cnt->eval += current; }
        for (int i = 0; i < current; i++) e8_xeval4(&splits[i], &splits[i], &k);
        for (int i = 0; i < current; ++i) todo[i] -= 2;
        --current;
    }
    *last = splits[current];
    return bad;
}
#endif
