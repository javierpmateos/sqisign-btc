// 8-lane lockstep port of ec_biscalar_mul_verif (Algorithm 9 of ePrint 2017/212, Round-3 code).
// The scalar control flow is data-dependent, so it is traced first, per lane, on plain integers; the vector loop
// then replays every lane's trace with masks: each step computes one xADD and one xDBL with operands selected per
// lane. Same formulas as the reference, so the points are bit-identical.
#ifndef BISC8_H
#define BISC8_H
#include <string.h>
#include "../chain1d/chain1d8.h"
#include "../basis/basis8.h"

#define BS_W 4                     // 256-bit scalars (kbits <= 198 here)
#define BS_MAXIT 1024
typedef struct { uint64_t w[BS_W]; } bsn_t;
static int bs_cmp(const bsn_t *a, const bsn_t *b) { for (int i = BS_W - 1; i >= 0; i--) if (a->w[i] != b->w[i]) return a->w[i] < b->w[i] ? -1 : 1; return 0; }
static int bs_zero(const bsn_t *a) { uint64_t o = 0; for (int i = 0; i < BS_W; i++) o |= a->w[i]; return !o; }
static int bs_one(const bsn_t *a) { if (a->w[0] != 1) return 0; for (int i = 1; i < BS_W; i++) if (a->w[i]) return 0; return 1; }
static void bs_sub(bsn_t *a, const bsn_t *b) { unsigned __int128 br = 0; for (int i = 0; i < BS_W; i++) { unsigned __int128 x = (unsigned __int128)a->w[i] - b->w[i] - br; a->w[i] = (uint64_t)x; br = (x >> 64) & 1; } }
static void bs_shr1(bsn_t *a) { for (int i = 0; i < BS_W; i++) a->w[i] = (a->w[i] >> 1) | (i + 1 < BS_W ? a->w[i + 1] << 63 : 0); }
static void bs_shl2(bsn_t *r, const bsn_t *a) { for (int i = BS_W - 1; i >= 0; i--) r->w[i] = (a->w[i] << 2) | (i ? a->w[i - 1] >> 62 : 0); }
static void bs_load(bsn_t *r, const uint64_t *d, int kbits) {
    memset(r, 0, sizeof *r);
    for (int i = 0; i < BS_W && 64 * i < kbits; i++) {
        int b = kbits - 64 * i; r->w[i] = b >= 64 ? d[i] : d[i] & ((1ULL << b) - 1);
    }
}

// trace of one lane: ops[i] = case (0..3) | swap << 2; tail doublings; final s1
typedef struct { uint8_t ops[BS_MAXIT]; int n, tail, ok, need_mul; bsn_t s1; } bs_trace_t;
static void bs_make_trace(bs_trace_t *t, const uint64_t *sP, const uint64_t *sQ, int kbits) {
    bsn_t s0, s1, t0; bs_load(&s0, sP, kbits); bs_load(&s1, sQ, kbits);
    t->n = t->tail = 0; t->ok = !(bs_zero(&s0) && bs_zero(&s1)); t->need_mul = 0;
    while (!bs_zero(&s0)) {
        int sw = 0, c;
        if (bs_cmp(&s1, &s0) < 0) { bsn_t x = s0; s0 = s1; s1 = x; sw = 1; }
        bs_shl2(&t0, &s0);
        if (bs_cmp(&s1, &t0) < 0) { bs_sub(&s1, &s0); c = 0; }
        else if ((s1.w[0] & 1) == (s0.w[0] & 1)) { bs_sub(&s1, &s0); bs_shr1(&s1); c = 1; }
        else if (!(s1.w[0] & 1)) { bs_shr1(&s1); c = 2; }
        else { bs_shr1(&s0); c = 3; }
        if (t->n >= BS_MAXIT) { t->ok = 0; return; }
        t->ops[t->n++] = (uint8_t)(c | sw << 2);
    }
    while (t->ok && !(s1.w[0] & 1)) { bs_shr1(&s1); t->tail++; }
    t->s1 = s1; t->need_mul = !bs_one(&s1);
}

// ec_xADD: R = P + Q given PQ = P - Q
C8 void e8_xADD(ecp8_t *R, const ecp8_t *P, const ecp8_t *Q, const ecp8_t *PQ) {
    fp2_8_t t0, t1, t2, t3;
    fp2_8_add(&t0, &P->x, &P->z);
    fp2_8_sub_off(&t1, &P->x, &P->z, FP8_32P);
    fp2_8_add(&t2, &Q->x, &Q->z);
    fp2_8_sub_off(&t3, &Q->x, &Q->z, FP8_32P);
    fp2_8_mul(&t0, &t0, &t3);
    fp2_8_mul(&t1, &t1, &t2);
    fp2_8_add(&t2, &t0, &t1);
    fp2_8_sub_off(&t3, &t0, &t1, FP8_32P);
    fp2_8_sqr(&t2, &t2);
    fp2_8_sqr(&t3, &t3);
    fp2_8_mul(&R->x, &PQ->z, &t2);
    fp2_8_mul(&R->z, &PQ->x, &t3);
}
C8 void e8_sel(ecp8_t *r, __mmask8 m, const ecp8_t *a, const ecp8_t *b) {   // r = m ? b : a
    fp2_8_select(&r->x, m, &a->x, &b->x); fp2_8_select(&r->z, m, &a->z, &b->z);
}
C8 __mmask8 e8_haszero(const ecp8_t *P) { return z8(&P->x) | z8(&P->z); }

// res = [sP]P + [sQ]Q for 8 lanes (x-only, from P, Q, P-Q). Returns lanes failing (as the reference returns 0).
// Lanes with need_mul set are left for the caller (reference ec_mul on that lane); their mask is in *need_mul.
static inline __attribute__((target("avx512f,avx512ifma")))
__mmask8 bisc8(ecp8_t *res, __mmask8 *need_mul, const bs_trace_t tr[8], const ecp8_t *P, const ecp8_t *Q,
               const ecp8_t *PmQ, const fp2_8_t *A24x) {
    ecp8_t A24 = {*A24x, *A24x};                 // only .x is used by the normalized doubling
    __mmask8 bad = e8_haszero(P) | e8_haszero(Q) | e8_haszero(PmQ), nm = 0;
    int maxn = 0, maxt = 0;
    for (int L = 0; L < 8; L++) {
        if (!tr[L].ok) bad |= 1 << L;
        if (tr[L].n > maxn) maxn = tr[L].n;
        if (tr[L].tail > maxt) maxt = tr[L].tail;
        if (tr[L].need_mul) nm |= 1 << L;
    }
    ecp8_t x0 = *P, x1 = *Q, xd = *PmQ, U, V, W, D, ADD, DBL;
    fp8_t sA24; fp8_add(&sA24, &A24x->re, &A24x->im);
    for (int it = 0; it < maxn; it++) {
        __mmask8 act = 0, sw = 0, c[4] = {0, 0, 0, 0};
        for (int L = 0; L < 8; L++) if (it < tr[L].n) {
            uint8_t o = tr[L].ops[it]; act |= 1 << L; sw |= (o >> 2 & 1) << L; c[o & 3] |= 1 << L;
        }
        // optional swap of x0, x1
        ecp8_t a0 = x0; e8_sel(&x0, sw, &x0, &x1); e8_sel(&x1, sw, &x1, &a0);
        __mmask8 c12 = c[0] | c[1], c34 = c[2] | c[3];
        e8_sel(&U, c[2], &x0, &x1);                          // c3: x1, else x0
        e8_sel(&V, c34, &x1, &xd);                           // c1,c2: x1; c3,c4: xdiff
        e8_sel(&W, c[2], &xd, &x0); e8_sel(&W, c[3], &W, &x1);   // c1,c2: xdiff; c3: x0; c4: x1
        e8_sel(&D, c[3], &x1, &x0);                          // c4 doubles x0, the others x1
        e8_xADD(&ADD, &U, &V, &W);
        e8_xDBL_A24n_pre(&DBL, &D, &A24, &sA24);
        // the reference checks ADD in every case and DBL in cases 2-4
        bad |= act & (e8_haszero(&ADD) | (c[1] | c34) & e8_haszero(&DBL));
        // in-place updates (xdiff first: case 1 stores the old x0 there)
        e8_sel(&xd, act & c[0], &xd, &x0); e8_sel(&xd, act & c34, &xd, &ADD);
        e8_sel(&x0, act & c12, &x0, &ADD); e8_sel(&x0, act & c[3], &x0, &DBL);
        e8_sel(&x1, act & (c[1] | c[2]), &x1, &DBL);
    }
    for (int it = 0; it < maxt; it++) {
        __mmask8 act = 0;
        for (int L = 0; L < 8; L++) if (it < tr[L].tail) act |= 1 << L;
        e8_xDBL_A24n(&DBL, &x1, &A24); e8_sel(&x1, act, &x1, &DBL);
    }
    bad |= (__mmask8)~nm & e8_haszero(&x1);
    *res = x1; *need_mul = nm & (__mmask8)~bad;
    return bad;
}

// xMUL of the reference (Montgomery ladder over all kbits bits, from (1:0)), 8 lanes, per-lane scalars k[L].
static inline __attribute__((target("avx512f,avx512ifma")))
void xmul8(ecp8_t *Q, const ecp8_t *P, const bsn_t k[8], int kbits, const fp2_8_t *A24x) {
    ecp8_t R0, R1 = *P;
    fp8_const(&R0.x.re, B8_ONE); fp8_zero(&R0.x.im); fp8_zero(&R0.z.re); fp8_zero(&R0.z.im);
    unsigned prev[8] = {0}; fp8_t sA; fp8_add(&sA, &A24x->re, &A24x->im);
    for (int i = kbits - 1; i >= 0; i--) {
        __mmask8 sw = 0;
        for (int L = 0; L < 8; L++) { unsigned bit = (k[L].w[i >> 6] >> (i & 63)) & 1; sw |= (bit ^ prev[L]) << L; prev[L] = bit; }
        e8_cswap(&R0, &R1, sw);
        e8_xDBLADD_pre(&R0, &R1, &R0, &R1, P, A24x, &sA);
    }
    __mmask8 sw = 0; for (int L = 0; L < 8; L++) sw |= prev[L] << L;
    e8_cswap(&R0, &R1, sw);
    *Q = R0;
}
#endif
