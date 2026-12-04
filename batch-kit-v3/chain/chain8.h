// 8-lane port of the generic steps of the official 2D theta chain (theta_chain_compute_impl, verification mode).
// Mirrors the official formulas exactly (same projective scalings), so outputs match the official code bit-for-bit
// after converting Montgomery forms. Bounds (lazy reduction): points < 10p after DBL/eval, TT < 8p, all mul inputs
// far below 2^340, every sub_off subtrahend below its offset.
#ifndef CHAIN8_H
#define CHAIN8_H
#include "../fp8/theta8.h"

typedef struct {
    theta8_t inv_dual, inv_sqr, dbl_data;
    int precomputation;
    theta8_sum_t sdu, ssq;           // re+im sums of inv_dual / inv_sqr (valid with the values)
} struct8_t;

// to_squared_theta: square, then Hadamard. in: any bound with imag < 128p; out < 8p.
FP8_INL void t8_to_squared(theta8_t *o, const theta8_t *in) {
    theta8_t a; theta8_square_raw(&a, in); theta8_hadamard(o, &a, FP8_4P);
}
// Hadamard of a point < 10p (subtrahends < 20p < 32p); out < 52p.
FP8_INL void t8_had_pt(theta8_t *o, const theta8_t *in) { theta8_t a = *in; theta8_hadamard(o, &a, FP8_32P); }

FP8_INL __mmask8 fp2_8_is_zero_mask(const fp2_8_t *a) { return fp8_is_zero_mask(&a->re) & fp8_is_zero_mask(&a->im); }

// theta_precomputation: extract the dual null point, square it, invert projectively. No field inversion.
static inline __attribute__((target("avx512f,avx512ifma"))) void s8_precompute(struct8_t *A) {
    if (A->precomputation) return;
    theta8_t d; fp2_8_t tmp;
    d.t = A->inv_dual.z; d.z = A->inv_dual.t;
    fp2_8_mul(&tmp, &A->dbl_data.x, &A->dbl_data.t);
    fp2_8_mul(&d.x, &tmp, &A->dbl_data.y);
    fp2_8_mul(&d.y, &tmp, &A->dbl_data.z);
    t8_to_squared(&d, &d);
    fp2_8_t a, dd;                               // theta_invert_point
    fp2_8_mul(&a, &d.x, &d.y); fp2_8_mul(&dd, &d.z, &d.t);
    fp2_8_mul(&A->inv_sqr.x, &d.y, &dd); fp2_8_mul(&A->inv_sqr.y, &d.x, &dd);
    fp2_8_mul(&A->inv_sqr.z, &d.t, &a);  fp2_8_mul(&A->inv_sqr.t, &d.z, &a);
    theta8_sums(&A->ssq, &A->inv_sqr);
    A->precomputation = 1;
}

static inline __attribute__((target("avx512f,avx512ifma")))
void s8_DBL_iter(theta8_t *out, struct8_t *A, const theta8_t *in, unsigned e) {
    s8_precompute(A);
    theta8_DBL_pre(out, &A->inv_sqr, &A->ssq, &A->inv_dual, &A->sdu, in);
    for (unsigned i = 1; i < e; i++) theta8_DBL_pre(out, &A->inv_sqr, &A->ssq, &A->inv_dual, &A->sdu, out);
}

// theta_isogeny_compute. Returns the lane mask of FAILED checks (0 = all lanes fine).
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 s8_compute(struct8_t *out, const theta8_t *T1, const theta8_t *T2, int dual, int verify) {
    out->precomputation = 0;
    theta8_t TT1, TT2;
    if (dual) { t8_had_pt(&TT1, T1); t8_to_squared(&TT1, &TT1); t8_had_pt(&TT2, T2); t8_to_squared(&TT2, &TT2); }
    else      { t8_to_squared(&TT1, T1); t8_to_squared(&TT2, T2); }
    __mmask8 bad = 0;
    if (verify)
        bad = fp2_8_is_zero_mask(&TT2.x) | fp2_8_is_zero_mask(&TT2.y) | fp2_8_is_zero_mask(&TT2.z) |
              fp2_8_is_zero_mask(&TT2.t) | fp2_8_is_zero_mask(&TT1.x) | fp2_8_is_zero_mask(&TT1.y);
    fp2_8_t t1, t2;
    fp2_8_mul(&t1, &TT1.y, &TT2.t);
    fp2_8_mul(&t2, &TT1.x, &TT2.z);
    fp2_8_mul(&out->inv_dual.x, &t1, &TT2.z);
    fp2_8_mul(&out->inv_dual.z, &t1, &TT2.x);
    fp2_8_mul(&out->inv_dual.y, &t2, &TT2.t);
    fp2_8_mul(&out->inv_dual.t, &t2, &TT2.y);
    out->dbl_data.x = TT2.x; out->dbl_data.y = TT1.x; out->dbl_data.z = TT1.y; out->dbl_data.t = TT2.y;
    theta8_sums(&out->sdu, &out->inv_dual);
    if (verify) {
        fp2_8_t d;
        fp2_8_mul(&t1, &TT1.z, &out->inv_dual.z);
        fp2_8_mul(&t2, &TT1.t, &out->inv_dual.t);
        fp2_8_sub_off(&d, &t1, &t2, FP8_32P);
        bad |= (__mmask8)~fp2_8_is_zero_mask(&d);
    }
    return bad;
}

static inline __attribute__((target("avx512f,avx512ifma")))
void s8_eval(theta8_t *out, const struct8_t *phi, const theta8_t *P, int dual) {
    theta8_t a;
    if (dual) { t8_had_pt(&a, P); t8_to_squared(&a, &a); } else t8_to_squared(&a, P);
    theta8_product_pre(out, &a, &phi->inv_dual, &phi->sdu);
}

// Generic steps. Q1/Q2: kernel stacks [space], todo[space], current as left by gluing. numP = 0 in verification.
// Returns failure lane mask. Counters (optional) count DBLs and evals for the cost model.
typedef struct { unsigned long dbl, eval, comp; } chain_cnt_t;
// Optional optimal strategy (dynamic programming with measured 8-lane costs: doubling 377, evaluation 197 cycles).
// The reference halves (todo/2). Same isogenies, same final curve; intermediate points differ by projective factors.
static int chain8_opt_strategy = 0;
static uint16_t chain8_split[256];
static void chain8_init_strategy(double p, double q) {
    double S[256]; S[1] = 0; chain8_split[1] = 0;
    for (int m = 2; m < 256; m++) {
        S[m] = 1e300;
        for (int i = 1; i < m; i++) { double c = S[i] + S[m - i] + (m - i) * p + i * q; if (c < S[m]) { S[m] = c; chain8_split[m] = (uint16_t)(m - i); } }
    }
}
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 chain8_generic(struct8_t *step, theta8_t *Q1, theta8_t *Q2, uint16_t *todo, int current, uint16_t n,
                        int verify_mode, chain_cnt_t *cnt) {
    __mmask8 bad = 0;
    theta8_sums(&step->sdu, &step->inv_dual);
    if (step->precomputation) theta8_sums(&step->ssq, &step->inv_sqr);
    for (uint16_t i = 1; current >= 0 && todo[current]; ++i) {
        int is_not_step2 = (i != 1);
        while (todo[current] != 1) {
            ++current;
            uint16_t nd = chain8_opt_strategy ? chain8_split[todo[current - 1]] : todo[current - 1] / 2;
            s8_DBL_iter(&Q1[current], step, &Q1[current - 1], nd);
            s8_DBL_iter(&Q2[current], step, &Q2[current - 1], nd);
            if (cnt) cnt->dbl += 2 * nd;
            todo[current] = todo[current - 1] - nd;
        }
        bad |= s8_compute(step, &Q1[current], &Q2[current], is_not_step2, (i == n - 1) ? 0 : verify_mode);
        if (cnt) cnt->comp++;
        for (int j = 0; j < current; ++j) {
            s8_eval(&Q1[j], step, &Q1[j], is_not_step2);
            s8_eval(&Q2[j], step, &Q2[j], is_not_step2);
            if (cnt) cnt->eval += 2;
            --todo[j];
        }
        --current;
    }
    return bad;
}
#endif
