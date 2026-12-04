// 8-lane port of the evaluation part of gluing_start_chain (after gluing_compute): barycentric coordinates,
// gluing_eval_point_bary (change of coordinates, squares, Hadamard), theta_invert_point. Reference formulas.
#ifndef GLUE_REST8_H
#define GLUE_REST8_H
#include "../chain/chain8.h"
#include "../chain1d/chain1d8.h"

typedef struct { fp2_8_t u, v, w; } bary8_t;
typedef struct { fp2_8_t m[4][4]; } gmat8_t;

static inline __attribute__((target("avx512f,avx512ifma")))
void e8_bary(bary8_t *o, const ecp8_t *P, const ecp8_t *Q, const ecp8_t *PmQ) {
    fp2_8_t t0, t1, t2, t3;
    fp2_8_add(&t0, &P->x, &P->z);
    fp2_8_sub_off(&t1, &P->x, &P->z, FP8_32P);
    fp2_8_add(&t2, &Q->x, &Q->z);
    fp2_8_sub_off(&t3, &Q->x, &Q->z, FP8_32P);
    fp2_8_mul(&t0, &t0, &t3);
    fp2_8_mul(&t1, &t1, &t2);
    fp2_8_add(&t2, &t1, &t0);
    fp2_8_sub_off(&t3, &t1, &t0, FP8_32P);
    fp2_8_mul(&t0, &PmQ->z, &t2);
    fp2_8_sqr(&t0, &t0);
    fp2_8_mul(&t1, &t3, &PmQ->x);
    fp2_8_mul(&t2, &t3, &PmQ->z);
    fp2_8_sqr(&t3, &t1);
    fp2_8_add(&o->u, &t3, &t0);
    fp2_8_sub_off(&o->v, &t3, &t0, FP8_4P);
    fp2_8_mul(&o->w, &t1, &t2);
    fp2_8_add(&o->w, &o->w, &o->w);
}
static inline __attribute__((target("avx512f,avx512ifma")))
void g8_change(theta8_t *res, const gmat8_t *M, const theta8_t *P, int t_not_zero) {
    const fp2_8_t *in[4] = {&P->x, &P->y, &P->z, &P->t};
    fp2_8_t out[4], x1;
    for (int r = 0; r < 4; r++) {
        fp2_8_mul(&out[r], in[0], &M->m[r][0]);
        for (int c = 1; c < 3 + (t_not_zero != 0); c++) { fp2_8_mul(&x1, in[c], &M->m[r][c]); fp2_8_add(&out[r], &out[r], &x1); }
    }
    res->x = out[0]; res->y = out[1]; res->z = out[2]; res->t = out[3];
}
static inline __attribute__((target("avx512f,avx512ifma")))
void g8_eval_bary(theta8_t *image, const bary8_t *a1, const bary8_t *a2, const gmat8_t *M, const theta8_t *aux_inv,
                  int dual) {
    theta8_t T1, T2; fp2_8_t s1, s2;
    fp2_8_mul(&T1.x, &a1->u, &a2->u);
    fp2_8_mul(&T2.t, &a1->v, &a2->v);
    fp2_8_add(&T1.x, &T1.x, &T2.t);
    fp2_8_mul(&T1.y, &a1->u, &a2->w);
    fp2_8_mul(&T1.z, &a1->w, &a2->u);
    fp2_8_mul(&T1.t, &a1->w, &a2->w);
    fp2_8_add(&s1, &a1->u, &a1->v);
    fp2_8_add(&s2, &a2->u, &a2->v);
    fp2_8_mul(&T2.x, &s1, &s2);
    fp2_8_sub_off(&T2.x, &T2.x, &T1.x, FP8_32P);
    fp2_8_mul(&T2.y, &a1->v, &a2->w);
    fp2_8_mul(&T2.z, &a1->w, &a2->v);
    fp8_zero(&T2.t.re); fp8_zero(&T2.t.im);
    g8_change(&T1, M, &T1, 1);
    g8_change(&T2, M, &T2, 0);
    theta8_square(&T1, &T1);
    theta8_square(&T2, &T2);
    fp2_8_sub_off(&T1.x, &T1.x, &T2.x, FP8_4P);
    fp2_8_sub_off(&T1.y, &T1.y, &T2.y, FP8_4P);
    fp2_8_sub_off(&T1.z, &T1.z, &T2.z, FP8_4P);
    fp2_8_sub_off(&T1.t, &T1.t, &T2.t, FP8_4P);
    theta8_t H; theta8_hadamard(&H, &T1, FP8_32P);
    theta8_product(image, &H, aux_inv);
    if (!dual) { theta8_t I = *image; theta8_hadamard(image, &I, FP8_32P); }
}
static inline __attribute__((target("avx512f,avx512ifma")))
void t8_invert(theta8_t *inv, const theta8_t *in) {
    fp2_8_t a, d;
    fp2_8_mul(&a, &in->x, &in->y); fp2_8_mul(&d, &in->z, &in->t);
    fp2_8_mul(&inv->x, &in->y, &d); fp2_8_mul(&inv->y, &in->x, &d);
    fp2_8_mul(&inv->z, &in->t, &a); fp2_8_mul(&inv->t, &in->z, &a);
}
#endif
