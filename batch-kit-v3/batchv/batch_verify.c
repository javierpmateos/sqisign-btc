// End-to-end batch verifier: 8 SQIsign Round-3 (p324_3) signatures in lockstep.
// 8-lane IFMA: basis from hint (x3), challenge ladder, 1D chain, gluing ladders, 2D generic steps.
// Scalar (official code, per lane): decoding, cheap checks, normalizations, bi-scalar multiplication, rest of
// gluing, splitting, hash. Conversions between the two representations are included in the timings.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>
#include <verification.h>
#include <encoded_sizes.h>
#include <fips202.h>
#include <hd.h>
#include "theta_structure.h"
#include "gluing.h"
#include "../basis/basis8.h"
#include "../chain/chain8.h"
#include "../chain/glue8.h"
#include "bisc8.h"
#include "glue_rest8.h"
#include "mont8.h"
#include "gcomp8.h"
uint8_t ec_find_max_coefficient_in_list(fp2_t *max, const fp2_t *list, const uint8_t len);
int mont_check = 0, mont_mismatch = 0, mont_checked = 0;
static void mont_finish(ec_curve_t *E, const fp2_t A[3]) {   /* scalar tail of ec_theta_to_montgomery */
    fp2_t c[6]; for (int k = 0; k < 3; k++) { c[k] = A[k]; fp2_neg(&c[3 + k], &A[k]); }
    ec_curve_init(E); (void)ec_find_max_coefficient_in_list(&E->A, c, 6); ec_normalize_curve_and_A24(E);
}
int gluing_batch_compute(theta_gluing_t *, const theta_couple_curve_t *, theta_couple_point_t *, theta_couple_point_t *,
                         theta_couple_point_t *, theta_couple_point_t *, int, int8_t);
int glue_check = 0, glue_mismatch = 0, glue_checked = 0;
uint32_t ec_has_zero_coordinate(const ec_point_t *P);
int scalar_ecmul = 0, bisc_check = 0, bisc_mismatch = 0, bisc_calls = 0, bisc_mul = 0;

_Static_assert(sizeof(fp2_t) == 96, "fp2_t layout");
// hooks exported from the batch tree
void gluing_batch_prepare(theta_couple_point_t T0[4], const theta_kernel_couple_points_t *ker);
int gluing_batch_finish(theta_gluing_t *, theta_point_t *, theta_point_t *, uint16_t *, int,
                        const theta_couple_curve_t *, theta_couple_point_t *, theta_couple_point_t *,
                        theta_couple_point_t *, theta_couple_point_t *, int8_t);
void theta_batch_generic_setup(theta_structure_t *, const theta_gluing_t *);
int theta_batch_split(theta_couple_curve_t *, theta_structure_t *);
int verify_batch_precheck(const signature_t *, const public_key_t *, ec_curve_t *);

static const uint64_t K_IN[7] = {0x55555ULL, 0, 0, 0, 0, 0, 0x1000ULL};                      // 2^344 mod p
static const uint64_t K_OUT[7] = {0x5555555555555ULL, 0x55ULL, 0, 0, 0, 0, 0x1000ULL};       // 2^384 mod p

// ---------- conversions: official fp (6 x u64, Montgomery 2^384, < 2^384) <-> fp8 lane (Montgomery 2^364) ----------
typedef const uint64_t *src8_t[8];
static __attribute__((target("avx512f,avx512ifma"))) void cv_in(fp8_t *r, const uint64_t *s[8]) {
    uint64_t v[7][8];
    for (int L = 0; L < 8; L++) {
        const uint64_t *w = s[L];
        for (int j = 0; j < 7; j++) {                       // 52-bit limb j = bits [52j, 52j+52)
            int b = 52 * j, q = b >> 6, o = b & 63;
            unsigned __int128 x = w[q];
            if (q + 1 < 6) x |= (unsigned __int128)w[q + 1] << 64;
            v[j][L] = (uint64_t)(x >> o) & ((1ULL << 52) - 1);
        }
    }
    fp8_t t; for (int j = 0; j < 7; j++) t.l[j] = _mm512_loadu_si512(v[j]); FP8_B(t.b = 1.35; t.u = 0);   /* official: < 2^326 */
    fp8_t k; fp8_const(&k, K_IN); fp8_mul(r, &t, &k);
}
static const uint64_t P64[6] = {0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL,
                                0xffffffffffffffffULL, 0xffffffffffffffffULL, 0x000000000000002fULL};   /* p = 0x2f ff..ff */
static __attribute__((target("avx512f,avx512ifma"))) void cv_out(uint64_t *d[8], const fp8_t *a) {
    fp8_t k, t; fp8_const(&k, K_OUT); fp8_mul(&t, a, &k);          // value < 2p, limbs normalized
    int64_t v[7][8]; for (int j = 0; j < 7; j++) _mm512_storeu_si512(v[j], t.l[j]);
    for (int L = 0; L < 8; L++) {
        uint64_t w[6] = {0};
        for (int j = 0; j < 7; j++) {
            int b = 52 * j, q = b >> 6, o = b & 63; unsigned __int128 x = (unsigned __int128)(uint64_t)v[j][L] << o;
            w[q] |= (uint64_t)x; if (q + 1 < 6) w[q + 1] |= (uint64_t)(x >> 64);
        }
        int ge = 1;                                                  // w >= p ?
        for (int i = 5; i >= 0; i--) { if (w[i] != P64[i]) { ge = w[i] > P64[i]; break; } }
        if (ge) { unsigned __int128 br = 0; for (int i = 0; i < 6; i++) { unsigned __int128 x = (unsigned __int128)w[i] - P64[i] - br; w[i] = (uint64_t)x; br = (x >> 64) & 1; } }
        memcpy(d[L], w, 48);
    }
}
#define FP_RE(p) ((uint64_t *)&(p)->re)
#define FP_IM(p) ((uint64_t *)&(p)->im)
#define GATHER(name, expr) const uint64_t *name[8]; for (int L = 0; L < 8; L++) name[L] = (const uint64_t *)(expr)
#define SCATTER(name, expr) uint64_t *name[8]; for (int L = 0; L < 8; L++) name[L] = (uint64_t *)(expr)
#define IN2(dst, EXPR) do { GATHER(_r, &((EXPR).re)); GATHER(_i, &((EXPR).im)); cv_in(&(dst)->re, _r); cv_in(&(dst)->im, _i); } while (0)
#define OUT2(EXPR, src) do { SCATTER(_r, &((EXPR).re)); SCATTER(_i, &((EXPR).im)); cv_out(_r, &(src)->re); cv_out(_i, &(src)->im); } while (0)
#define INP(dst, EXPR) do { IN2(&(dst)->x, (EXPR).x); IN2(&(dst)->z, (EXPR).z); } while (0)
#define OUTP(EXPR, src) do { OUT2((EXPR).x, &(src)->x); OUT2((EXPR).z, &(src)->z); } while (0)
#define INT(dst, EXPR) do { IN2(&(dst)->x, (EXPR).x); IN2(&(dst)->y, (EXPR).y); IN2(&(dst)->z, (EXPR).z); IN2(&(dst)->t, (EXPR).t); } while (0)
#define OUTT(EXPR, src) do { OUT2((EXPR).x, &(src)->x); OUT2((EXPR).y, &(src)->y); OUT2((EXPR).z, &(src)->z); OUT2((EXPR).t, &(src)->t); } while (0)

typedef struct {
    public_key_t pk; signature_t sig; const unsigned char *m; size_t l;
    ec_curve_t Epk, E_chall, E_aux; ec_basis_t Bpk, Bch, Bax; ec_point_t kernel, last;
    theta_couple_curve_t E12; theta_kernel_couple_points_t ker;
    theta_couple_point_t T[4][6]; theta_gluing_t first; theta_point_t Q1[9], Q2[9]; uint16_t todo[9];
    theta_structure_t cod; fp2_t Acom[3]; int alive;
} lane_t;

static void kill_lanes(lane_t *Ln, __mmask8 m) { for (int L = 0; L < 8; L++) if (m >> L & 1) Ln[L].alive = 0; }

// one basis step (8 lanes) with scalar fallback
static __attribute__((target("avx512f,avx512ifma")))
void basis_step(lane_t *Ln, int which, int f) {
    fp2_8_t A; __mmask8 hA = 0; uint8_t hP[8]; basis8_t o;
    ec_curve_t *E[8]; ec_basis_t *B[8]; uint8_t h[8];
    for (int L = 0; L < 8; L++) {
        E[L] = which == 0 ? &Ln[L].Epk : which == 1 ? &Ln[L].E_chall : &Ln[L].E_aux;
        B[L] = which == 0 ? &Ln[L].Bpk : which == 1 ? &Ln[L].Bch : &Ln[L].Bax;
        h[L] = which == 0 ? Ln[L].pk.hint_pk : which == 1 ? Ln[L].sig.hint_chall : Ln[L].sig.hint_aux;
        ec_normalize_curve_and_A24(E[L]);                     // side effect of the official from_hint
        hA |= (h[L] & 1) << L; hP[L] = h[L] >> 1;
    }
    IN2(&A, E[L]->A);
    __mmask8 fb = basis8_from_hint(&o, &A, hA, hP, f);
    OUTP(B[L]->P, &o.P); OUTP(B[L]->Q, &o.Q); OUTP(B[L]->PmQ, &o.PmQ);
    for (int L = 0; L < 8; L++) if (fb >> L & 1)                   // A = 0 or hint_P = 0: official code
        if (!ec_curve_to_basis_2f_from_hint(B[L], E[L], f, h[L])) Ln[L].alive = 0;
}

uint64_t BT[12], BS[6], BR[8]; static int bt_on = 0;
#define TICK2(i) do { if (bt_on) BS[i] += __rdtsc(); } while (0)
#define TICK(i) do { if (bt_on) BT[i] += __rdtsc(); } while (0)
static const int NDBL[5] = {98, 49, 24, 12, 12};

// returns bit L set if signature L verifies
__attribute__((target("avx512f,avx512ifma")))
int batch_verify8(const unsigned char *pk_enc[8], const unsigned char *sig_enc[8], const unsigned char *m[8],
                  const size_t l[8], lane_t *Ln) {
    TICK(0);
    static int strat_init = 0; if (!strat_init) { strat_init = 1; chain8_init_strategy(377, 197); chain8_opt_strategy = !getenv("HALVING"); }
    int donor = -1;
    for (int L = 0; L < 8; L++) {
        lane_t *X = &Ln[L]; memset(X, 0, sizeof *X);
        public_key_from_bytes(&X->pk, pk_enc[L]); signature_from_bytes(&X->sig, sig_enc[L]);
        X->m = m[L]; X->l = l[L];
        X->alive = verify_batch_precheck(&X->sig, &X->pk, &X->E_aux);
        if (X->sig.chall_coeff[2] | X->sig.chall_coeff[3] | X->sig.chall_coeff[4] | X->sig.chall_coeff[5]) X->alive = 0;
        if (X->alive && donor < 0) donor = L;
    }
    if (donor < 0) return 0;
    for (int L = 0; L < 8; L++) if (!Ln[L].alive) {                 // dead lanes compute on a donor's data
        lane_t *X = &Ln[L]; X->pk = Ln[donor].pk; X->sig = Ln[donor].sig; X->E_aux = Ln[donor].E_aux;
    }
    for (int L = 0; L < 8; L++) Ln[L].Epk = Ln[L].pk.curve;
    TICK(1);
    // ---- challenge: basis of E_pk, ladder, 1D chain ----
    basis_step(Ln, 0, CHALLENGE_BITS + EC_EXTRA_TORSION);
    TICK(2);
    {
        fp2_8_t a24x; ecp8_t P, Q, PQ, K, A24, last; fp2_8_t A, C; uint64_t mm[8][2];
        IN2(&a24x, Ln[L].Epk.A24.x);
        INP(&P, Ln[L].Bpk.P); INP(&Q, Ln[L].Bpk.Q); INP(&PQ, Ln[L].Bpk.PmQ);
        for (int L = 0; L < 8; L++) { mm[L][0] = Ln[L].sig.chall_coeff[0]; mm[L][1] = Ln[L].sig.chall_coeff[1]; }
        kill_lanes(Ln, e8_ladder3pt(&K, mm, &P, &Q, &PQ, &a24x));
        IN2(&A, Ln[L].Epk.A); IN2(&C, Ln[L].Epk.C); INP(&A24, Ln[L].Epk.A24);
        kill_lanes(Ln, chain1d8(&A24, &last, &A, &C, &K, CHALLENGE_BITS + EC_EXTRA_TORSION, NULL));
        TICK(3);
        fp2_8_t Am[3]; fp2_t Ao[8][3];
        kill_lanes(Ln, m8_theta_to_mont(Am, &last.x, &last.z));
        for (int k = 0; k < 3; k++) OUT2(Ao[L][k], &Am[k]);
        for (int L = 0; L < 8; L++) mont_finish(&Ln[L].E_chall, Ao[L]);
        if (mont_check) {
            OUTP(Ln[L].last, &last);
            for (int L = 0; L < 8; L++) if (Ln[L].alive) {
                ec_curve_t E = Ln[L].Epk; mont_checked++;
                mont_mismatch += !ec_normalize_montgomery(&E, &Ln[L].last, NULL) || !fp2_is_equal(&E.A, &Ln[L].E_chall.A);
            }
        }
    }
    // ---- canonical bases of E_chall and E_aux, matrix application ----
    TICK(4);
    basis_step(Ln, 1, RESPONSE_BITS + HD_EXTRA_TORSION);
    basis_step(Ln, 2, RESPONSE_BITS + HD_EXTRA_TORSION);
    TICK(5);
    // ---- matrix application: two bi-scalar multiplications per signature (8 lanes, traced control flow) ----
    {
        const int kb = RESPONSE_BITS + HD_EXTRA_TORSION;
        static bs_trace_t trP[8], trQ[8]; ec_basis_t tmp[8]; __mmask8 a0 = 0;
        for (int L = 0; L < 8; L++) {
            lane_t *X = &Ln[L]; tmp[L] = X->Bch;
            if (fp2_is_zero(&X->E_chall.A)) a0 |= 1 << L; else ec_curve_normalize_A24(&X->E_chall);
            bs_make_trace(&trP[L], X->sig.mat_Bchall_can_to_B_chall[0][0], X->sig.mat_Bchall_can_to_B_chall[1][0], kb);
            bs_make_trace(&trQ[L], X->sig.mat_Bchall_can_to_B_chall[0][1], X->sig.mat_Bchall_can_to_B_chall[1][1], kb);
        }
        TICK2(0);
        if (getenv("BISC_STATS")) { static FILE *sf = NULL; if (!sf) sf = fopen(getenv("BISC_STATS"), "a");
            for (int L = 0; L < 8; L++) { int h[5] = {0};
                for (int i = 0; i < trP[L].n; i++) { h[trP[L].ops[i] & 3]++; h[4] += trP[L].ops[i] >> 2; }
                for (int i = 0; i < trQ[L].n; i++) { h[trQ[L].ops[i] & 3]++; h[4] += trQ[L].ops[i] >> 2; }
                if (getenv("BISC_OPS")) { static FILE *of = NULL; if (!of) of = fopen(getenv("BISC_OPS"), "a");
                    for (int i = 0; i < trP[L].n; i++) fputc('0' + trP[L].ops[i], of); fputc('\n', of);
                    for (int i = 0; i < trQ[L].n; i++) fputc('0' + trQ[L].ops[i], of); fputc('\n', of); }
                fprintf(sf, "%d %d %d %d %d %d %d %d %d\n", trP[L].n, trP[L].tail, trQ[L].n, trQ[L].tail, h[0], h[1], h[2], h[3], h[4]); } }
        fp2_8_t a24; ecp8_t P, Q, PQ, RP, RQ; __mmask8 mP, mQ;
        IN2(&a24, Ln[L].E_chall.A24.x);
        INP(&P, tmp[L].P); INP(&Q, tmp[L].Q); INP(&PQ, tmp[L].PmQ);
        __mmask8 bad = bisc8(&RP, &mP, trP, &P, &Q, &PQ, &a24) | bisc8(&RQ, &mQ, trQ, &P, &Q, &PQ, &a24);
        OUTP(Ln[L].Bch.P, &RP); OUTP(Ln[L].Bch.Q, &RQ);
        if (!scalar_ecmul) {                    // final ec_mul of the lanes with s1 != 1, gathered 8 at a time
            int slot_l[16], slot_q[16], ns = 0;
            for (int L = 0; L < 8; L++) if (!(a0 >> L & 1) && !(bad >> L & 1)) {
                if (mP >> L & 1) { slot_l[ns] = L; slot_q[ns++] = 0; }
                if (mQ >> L & 1) { slot_l[ns] = L; slot_q[ns++] = 1; }
            }
            for (int g = 0; g < ns; g += 8) {
                ec_point_t *pt[8]; ec_curve_t *cv[8]; bsn_t kk[8];
                for (int j = 0; j < 8; j++) {
                    int sidx = g + j < ns ? g + j : g;      // unused slots repeat the first one
                    lane_t *X = &Ln[slot_l[sidx]];
                    pt[j] = slot_q[sidx] ? &X->Bch.Q : &X->Bch.P; cv[j] = &X->E_chall;
                    kk[j] = slot_q[sidx] ? trQ[slot_l[sidx]].s1 : trP[slot_l[sidx]].s1;
                }
                ecp8_t Pin, Qout; fp2_8_t ax;
                { int L; (void)L; }
                #define GL(EXPR) for (int L = 0; L < 8; L++) (void)0
                { GATHER(_r, &pt[L]->x.re); GATHER(_i, &pt[L]->x.im); cv_in(&Pin.x.re, _r); cv_in(&Pin.x.im, _i); }
                { GATHER(_r, &pt[L]->z.re); GATHER(_i, &pt[L]->z.im); cv_in(&Pin.z.re, _r); cv_in(&Pin.z.im, _i); }
                { GATHER(_r, &cv[L]->A24.x.re); GATHER(_i, &cv[L]->A24.x.im); cv_in(&ax.re, _r); cv_in(&ax.im, _i); }
                xmul8(&Qout, &Pin, kk, kb, &ax);
                __mmask8 zq = e8_haszero(&Qout);
                ec_point_t outp[8];
                { SCATTER(_r, &outp[L].x.re); SCATTER(_i, &outp[L].x.im); cv_out(_r, &Qout.x.re); cv_out(_i, &Qout.x.im); }
                { SCATTER(_r, &outp[L].z.re); SCATTER(_i, &outp[L].z.im); cv_out(_r, &Qout.z.re); cv_out(_i, &Qout.z.im); }
                for (int j = 0; j < 8 && g + j < ns; j++) {
                    *pt[j] = outp[j]; bisc_mul++;
                    if (zq >> j & 1) Ln[slot_l[g + j]].alive = 0;
                }
            }
        }
        TICK2(1);
        for (int L = 0; L < 8; L++) {
            lane_t *X = &Ln[L];
            if (a0 >> L & 1) {                                  // A = 0: reference code for this lane
                if (!ec_biscalar_mul_verif(&X->Bch.P, X->sig.mat_Bchall_can_to_B_chall[0][0], X->sig.mat_Bchall_can_to_B_chall[1][0], kb, &tmp[L], &X->E_chall) ||
                    !ec_biscalar_mul_verif(&X->Bch.Q, X->sig.mat_Bchall_can_to_B_chall[0][1], X->sig.mat_Bchall_can_to_B_chall[1][1], kb, &tmp[L], &X->E_chall))
                    X->alive = 0;
                continue;
            }
            if (bad >> L & 1) { X->alive = 0; continue; }
            if (scalar_ecmul) {
                if (mP >> L & 1) { ec_mul(&X->Bch.P, trP[L].s1.w, kb, &X->Bch.P, &X->E_chall); bisc_mul++;
                                   if (ec_has_zero_coordinate(&X->Bch.P)) X->alive = 0; }
                if (mQ >> L & 1) { ec_mul(&X->Bch.Q, trQ[L].s1.w, kb, &X->Bch.Q, &X->E_chall); bisc_mul++;
                                   if (ec_has_zero_coordinate(&X->Bch.Q)) X->alive = 0; }
            }
            if (bisc_check && X->alive) {                        // compare with the reference, coordinate by coordinate
                ec_point_t rP, rQ; ec_curve_t E = X->E_chall;
                int okP = ec_biscalar_mul_verif(&rP, X->sig.mat_Bchall_can_to_B_chall[0][0], X->sig.mat_Bchall_can_to_B_chall[1][0], kb, &tmp[L], &E);
                int okQ = ec_biscalar_mul_verif(&rQ, X->sig.mat_Bchall_can_to_B_chall[0][1], X->sig.mat_Bchall_can_to_B_chall[1][1], kb, &tmp[L], &E);
                bisc_calls += 2;
                bisc_mismatch += !okP || !fp2_is_equal(&rP.x, &X->Bch.P.x) || !fp2_is_equal(&rP.z, &X->Bch.P.z);
                bisc_mismatch += !okQ || !fp2_is_equal(&rQ.x, &X->Bch.Q.x) || !fp2_is_equal(&rQ.z, &X->Bch.Q.z);
            }
        }
    }
    TICK2(2);
    for (int L = 0; L < 8; L++) {
        lane_t *X = &Ln[L];
        ec_copy_curve(&X->E12.E1, &X->E_chall); ec_copy_curve(&X->E12.E2, &X->E_aux);
        theta_copy_bases_to_kernel(&X->ker, &X->Bch, &X->Bax);
        ec_curve_normalize_A24(&X->E12.E1); ec_curve_normalize_A24(&X->E12.E2);
        if (mont_check) { theta_couple_point_t T0[4]; gluing_batch_prepare(T0, &X->ker); for (int w = 0; w < 4; w++) X->T[w][0] = T0[w]; }
    }
    TICK(6);
    // ---- gluing ladders (8 lanes) ----
    {
        fp2_8_t a24[2]; static ecp8_t T[4][6][2];
        IN2(&a24[0], Ln[L].E12.E1.A24.x); IN2(&a24[1], Ln[L].E12.E2.A24.x);
        {   // kernel points (B_chall.P, B_aux.P, B_chall.Q, B_aux.Q) normalised to z = 1: one inversion per lane
            ecp8_t kp[4]; fp2_8_t zz[4];
            INP(&kp[0], Ln[L].Bch.P); INP(&kp[1], Ln[L].Bax.P); INP(&kp[2], Ln[L].Bch.Q); INP(&kp[3], Ln[L].Bax.Q);
            for (int w = 0; w < 4; w++) zz[w] = kp[w].z;
            fp2_8_batch_inv(zz, 4);
            fp2_8_t one2, zero2; fp8_const(&one2.re, B8_ONE); fp8_zero(&one2.im); fp8_zero(&zero2.re); fp8_zero(&zero2.im);
            for (int w = 0; w < 4; w++) {
                fp2_8_mul(&T[w][0][0].x, &kp[w].x, &zz[w]); T[w][0][0].z = one2;
                T[w][0][1].x = one2; T[w][0][1].z = zero2;
            }
            if (mont_check) for (int w = 0; w < 4; w++) {
                ec_point_t got[8]; OUT2(got[L].x, &T[w][0][0].x);
                for (int L = 0; L < 8; L++) if (Ln[L].alive) { mont_checked++; mont_mismatch += !fp2_is_equal(&got[L].x, &Ln[L].T[w][0].P1.x); }
            }
            if (glue_check) for (int w = 0; w < 4; w++) { OUTP(Ln[L].T[w][0].P1, &T[w][0][0]); OUTP(Ln[L].T[w][0].P2, &T[w][0][1]); }
        }
        for (int w = 0; w < 4; w++)
            for (int k = 1; k <= 5; k++)
                g8_ladder(&T[w][k][0], &T[w][k][1], &T[w][k - 1][0], &T[w][k - 1][1], &T[w][0][0].x, NDBL[k - 1], &a24[w & 1]);
        for (int w = 0; w < 4; w++) { OUTP(Ln[L].T[w][5].P1, &T[w][5][0]); }
        if (glue_check) for (int w = 0; w < 4; w++) for (int k = 1; k <= 5; k++) { OUTP(Ln[L].T[w][k].P1, &T[w][k][0]); OUTP(Ln[L].T[w][k].P2, &T[w][k][1]); }
        TICK(7);
        // gluing isogeny itself (8 lanes)
        static gcomp8_t G; static gmat8_t Mg; theta8_t iK1, iK2, ip1, ip2, tmpt; bary8_t b1, b2; static theta8_t Q1[24], Q2[24];
        {
            ecp8_t A24a, A24b; fp2_8_t A1, C1, A2, C2;
            A24a.x = a24[0]; A24b.x = a24[1]; A24a.z = a24[0]; A24b.z = a24[1];     // .z unused (normalized)
            IN2(&A1, Ln[L].E12.E1.A); IN2(&C1, Ln[L].E12.E1.C); IN2(&A2, Ln[L].E12.E2.A); IN2(&C2, Ln[L].E12.E2.C);
            kill_lanes(Ln, g8_compute(&G, &A24a, &A1, &C1, &A24b, &A2, &C2, &T[0][5][0], &T[1][5][0], &T[2][5][0], &T[3][5][0]));
            Mg = G.M; iK1 = G.iK1; iK2 = G.iK2;
            if (mont_check) {
                fp2_t gm[8][16], gk[8][8], gc[8][4];
                for (int r = 0; r < 4; r++) for (int c = 0; c < 4; c++) OUT2(gm[L][4 * r + c], &G.M.m[r][c]);
                OUT2(gk[L][0], &G.iK1.x); OUT2(gk[L][1], &G.iK1.y); OUT2(gk[L][2], &G.iK1.z); OUT2(gk[L][3], &G.iK1.t);
                OUT2(gk[L][4], &G.iK2.x); OUT2(gk[L][5], &G.iK2.y); OUT2(gk[L][6], &G.iK2.z); OUT2(gk[L][7], &G.iK2.t);
                OUT2(gc[L][0], &G.codomain.x); OUT2(gc[L][1], &G.codomain.y); OUT2(gc[L][2], &G.codomain.z); OUT2(gc[L][3], &G.codomain.t);
                for (int L = 0; L < 8; L++) if (Ln[L].alive) {
                    lane_t *X = &Ln[L]; theta_gluing_t *F = &X->first;
                    if (!gluing_batch_compute(F, &X->E12, X->T[0], X->T[1], X->T[2], X->T[3], 5, -1)) { mont_mismatch++; continue; }
                    for (int k = 0; k < 16; k++) { mont_checked++; mont_mismatch += !fp2_is_equal(&gm[L][k], &F->M.m[k / 4][k % 4]); }
                    const fp2_t *rk[8] = {&F->inv_imageK1_8.x, &F->inv_imageK1_8.y, &F->inv_imageK1_8.z, &F->inv_imageK1_8.t,
                                          &F->inv_imageK2_8.x, &F->inv_imageK2_8.y, &F->inv_imageK2_8.z, &F->inv_imageK2_8.t};
                    for (int k = 0; k < 8; k++) { mont_checked++; mont_mismatch += !fp2_is_equal(&gk[L][k], rk[k]); }
                    const fp2_t *rc[4] = {&F->codomain.x, &F->codomain.y, &F->codomain.z, &F->codomain.t};
                    for (int k = 0; k < 4; k++) { mont_checked++; mont_mismatch += !fp2_is_equal(&gc[L][k], rc[k]); }
                }
            }
        }
        // images of the kernel stack through the gluing (8 lanes)
        e8_bary(&b1, &T[0][5][0], &T[0][0][0], &T[0][5][1]); e8_bary(&b2, &T[1][5][0], &T[1][0][0], &T[1][5][1]);
        g8_eval_bary(&Q1[0], &b1, &b2, &Mg, &iK1, 1);
        e8_bary(&b1, &T[2][5][0], &T[2][0][0], &T[2][5][1]); e8_bary(&b2, &T[3][5][0], &T[3][0][0], &T[3][5][1]);
        g8_eval_bary(&Q2[0], &b1, &b2, &Mg, &iK2, 1);
        t8_invert(&ip1, &Q1[0]); t8_invert(&ip2, &Q2[0]);
        tmpt = Q1[0]; theta8_hadamard(&Q1[0], &tmpt, FP8_32P);
        tmpt = Q2[0]; theta8_hadamard(&Q2[0], &tmpt, FP8_32P);
        for (int jj = 1; jj < 5; jj++) {
            e8_bary(&b1, &T[0][jj][0], &T[0][0][0], &T[0][jj][1]); e8_bary(&b2, &T[1][jj][0], &T[1][0][0], &T[1][jj][1]);
            g8_eval_bary(&Q1[jj], &b1, &b2, &Mg, &ip1, 0);
            e8_bary(&b1, &T[2][jj][0], &T[2][0][0], &T[2][jj][1]); e8_bary(&b2, &T[3][jj][0], &T[3][0][0], &T[3][jj][1]);
            g8_eval_bary(&Q2[jj], &b1, &b2, &Mg, &ip2, 0);
        }
        if (glue_check) {                       // compare with the reference evaluation, coordinate by coordinate
            for (int k = 0; k < 5; k++) { OUTT(Ln[L].Q1[k], &Q1[k]); OUTT(Ln[L].Q2[k], &Q2[k]); }
            for (int L = 0; L < 8; L++) {
                lane_t *X = &Ln[L]; if (!X->alive) continue;
                theta_gluing_t f2; theta_point_t R1[9], R2[9]; uint16_t td[6] = {196, 98, 49, 25, 13, 1};
                if (gluing_batch_finish(&f2, R1, R2, td, 5, &X->E12, X->T[0], X->T[1], X->T[2], X->T[3], -1) != 4) { glue_mismatch++; continue; }
                for (int k = 0; k < 5; k++) {
                    const fp2_t *a[8] = {&R1[k].x, &R1[k].y, &R1[k].z, &R1[k].t, &R2[k].x, &R2[k].y, &R2[k].z, &R2[k].t};
                    const fp2_t *b[8] = {&X->Q1[k].x, &X->Q1[k].y, &X->Q1[k].z, &X->Q1[k].t, &X->Q2[k].x, &X->Q2[k].y, &X->Q2[k].z, &X->Q2[k].t};
                    for (int e = 0; e < 8; e++) { glue_checked++; glue_mismatch += !fp2_is_equal(a[e], b[e]); }
                }
            }
        }
        TICK(8);
        // ---- 195 generic steps (8 lanes) ----
        struct8_t st; uint16_t todo[24] = {195, 97, 48, 24, 12};
        t8_invert(&st.inv_dual, &G.codomain);                       // theta_batch_generic_setup, 8 lanes
        { theta8_t sq; t8_to_squared(&sq, &G.codomain); t8_invert(&st.inv_sqr, &sq); }
        st.precomputation = 1;
        if (mont_check) {
            fp2_t a[8][8]; OUT2(a[L][0], &st.inv_dual.x); OUT2(a[L][1], &st.inv_dual.y); OUT2(a[L][2], &st.inv_dual.z); OUT2(a[L][3], &st.inv_dual.t);
            OUT2(a[L][4], &st.inv_sqr.x); OUT2(a[L][5], &st.inv_sqr.y); OUT2(a[L][6], &st.inv_sqr.z); OUT2(a[L][7], &st.inv_sqr.t);
            for (int L = 0; L < 8; L++) if (Ln[L].alive) {
                theta_batch_generic_setup(&Ln[L].cod, &Ln[L].first); theta_structure_t *c = &Ln[L].cod;
                const fp2_t *r[8] = {&c->inv_dual_null_point.x, &c->inv_dual_null_point.y, &c->inv_dual_null_point.z, &c->inv_dual_null_point.t,
                                     &c->inv_sqr_null_point.x, &c->inv_sqr_null_point.y, &c->inv_sqr_null_point.z, &c->inv_sqr_null_point.t};
                for (int k = 0; k < 8; k++) { mont_checked++; mont_mismatch += !fp2_is_equal(&a[L][k], r[k]); }
            }
        }
        kill_lanes(Ln, chain8_generic(&st, Q1, Q2, todo, 4, RESPONSE_BITS, 1, NULL));
        TICK(9);
        fp2_8_t Am[3];
        kill_lanes(Ln, m8_split(Am, &st));
        for (int k = 0; k < 3; k++) OUT2(Ln[L].Acom[k], &Am[k]);
        if (mont_check) { OUTT(Ln[L].cod.inv_dual_null_point, &st.inv_dual); OUTT(Ln[L].cod.dbl_data, &st.dbl_data); }
    }
    // ---- E_com from its coefficients, hash, compare ----
    int ok = 0;
    for (int L = 0; L < 8; L++) {
        lane_t *X = &Ln[L]; theta_couple_curve_t E34;
        uint64_t q0 = bt_on ? __rdtsc() : 0;
        if (!X->alive) continue;
        mont_finish(&E34.E1, X->Acom);
        if (mont_check) { theta_couple_curve_t R; mont_checked++;
            mont_mismatch += !theta_batch_split(&R, &X->cod) || !fp2_is_equal(&R.E1.A, &E34.E1.A); }
        uint64_t q1 = bt_on ? __rdtsc() : 0; if (bt_on) BR[2] += q1 - q0;
        scalar_t chk;
        if (fp2_is_one(&X->pk.curve.C)) {
            // Same bytes as hash_to_challenge: public_key_to_bytes encodes A/C, which with C = 1 is A itself. The
            // reference inverts C anyway (~16k cycles per call); here the inversion of 1 is skipped.
            unsigned char buf[PUBLICKEY_BYTES + FP2_ENCODED_BYTES];
            fp2_encode(buf, &X->pk.curve.A); buf[FP2_ENCODED_BYTES] = X->pk.hint_pk;
            fp2_encode(buf + PUBLICKEY_BYTES, &E34.E1.A);
            memset(chk, 0, sizeof chk);
            shake256incctx ctx; shake256_inc_init(&ctx);
            shake256_inc_absorb(&ctx, (const unsigned char *)"SQI", 3); shake256_inc_absorb(&ctx, buf, sizeof buf);
            shake256_inc_absorb(&ctx, X->m, X->l); shake256_inc_finalize(&ctx);
            shake256_inc_squeeze((void *)chk, CHALLENGE_BYTES, &ctx); shake256_inc_ctx_release(&ctx);
            if (mont_check) { scalar_t ref; hash_to_challenge(&ref, &X->pk, &E34.E1, X->m, X->l); mont_checked++;
                              mont_mismatch += memcmp(ref, chk, sizeof chk) != 0; }
        } else hash_to_challenge(&chk, &X->pk, &E34.E1, X->m, X->l);
        if (bt_on) BR[3] += __rdtsc() - q1;
        int eq = 1; for (int i = 0; i < NWORDS_ORDER; i++) eq &= X->sig.chall_coeff[i] == chk[i];
        ok |= eq << L;
    }
    TICK(10);
    return ok;
}
