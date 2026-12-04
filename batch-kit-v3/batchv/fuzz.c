// Differential fuzzing: 8-lane verifier vs reference protocols_verify, on adversarial mutations of real
// signatures, mixed in batches of eight. Usage: fuzz <seed> <n_items>. Prints counts per mutation class and any
// disagreement (with the item in hex, so it can be replayed).
#define main main_unused
#include "test_batch.c"
#undef main

static uint64_t rs;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
#define NCLS 14
static const char *cls_name[NCLS] = {
    "valid (unchanged)", "message bit", "signature bit (any)", "matrix entry bit", "matrix top bits 196-197",
    "hint bytes", "E_aux bytes", "challenge bytes", "public-key bit", "other key", "random signature",
    "all-zero / all-0xff sig", "two-bit sig + message", "matrix entries swapped"};

static void mutate(item_t *x, const item_t *V, int n, int c) {
    switch (c) {
    case 0: break;
    case 1: x->m[rnd() % x->ml] ^= 1 << (rnd() % 8); break;
    case 2: x->sig[rnd() % 200] ^= 1 << (rnd() % 8); break;
    case 3: x->sig[82 + rnd() % 100] ^= 1 << (rnd() % 8); break;                 // matrix region (4 x 25 bytes)
    case 4: { int e = rnd() % 4; x->sig[82 + 25 * e + 24] ^= (uint8_t)((1 + rnd() % 3) << 4); } break;   // bits 196-197
    case 5: x->sig[198 + rnd() % 2] = (uint8_t)rnd(); break;
    case 6: x->sig[rnd() % 82] = (uint8_t)rnd(); break;
    case 7: x->sig[182 + rnd() % 16] = (uint8_t)rnd(); break;
    case 8: x->pk[rnd() % 83] ^= 1 << (rnd() % 8); break;
    case 9: memcpy(x->pk, V[rnd() % n].pk, 83); break;
    case 10: for (int i = 0; i < 200; i++) x->sig[i] = (uint8_t)rnd(); break;
    case 11: memset(x->sig, (rnd() & 1) ? 0xff : 0x00, 200); break;
    case 12: x->sig[rnd() % 200] ^= 1 << (rnd() % 8); x->sig[rnd() % 200] ^= 1 << (rnd() % 8); x->m[rnd() % x->ml] ^= 1; break;
    case 13: { int a = rnd() % 4, b = rnd() % 4; uint8_t t[25]; memcpy(t, x->sig + 82 + 25 * a, 25);
               memcpy(x->sig + 82 + 25 * a, x->sig + 82 + 25 * b, 25); memcpy(x->sig + 82 + 25 * b, t, 25); } break;
    }
}
static void hexout(const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }
int main(int argc, char **argv) {
    rs = argc > 1 ? strtoull(argv[1], 0, 10) * 0x9e3779b97f4a7c15ULL + 1 : 1;
    long N = argc > 2 ? atol(argv[2]) : 8000; N -= N % 8;
    item_t *V = calloc(200, sizeof(item_t)); FILE *f = fopen("dataset.txt", "r"); char a[512], b[1024], c[512]; int n = 0;
    while (n < 200 && fscanf(f, "%511s %1023s %511s", a, b, c) == 3) { unhex(V[n].pk, a); unhex(V[n].sig, b); V[n].ml = unhex(V[n].m, c); n++; }
    lane_t *Ln = aligned_alloc(64, 8 * sizeof(lane_t));
    long cnt[NCLS] = {0}, acc_ref[NCLS] = {0}, dis = 0;
    item_t B[8]; int cl[8], res[8];
    for (long k = 0; k < N; k += 8) {
        for (int L = 0; L < 8; L++) {
            int base = rnd() % n; B[L] = V[base];
            cl[L] = (rnd() % 4 == 0) ? 0 : 1 + rnd() % (NCLS - 1);                 // ~25 % valid, rest mutated
            mutate(&B[L], V, n, cl[L]);
        }
        run_batch(B, 8, res, Ln);
        for (int L = 0; L < 8; L++) {
            int r = official(&B[L]); cnt[cl[L]]++; acc_ref[cl[L]] += r;
            if (r != res[L]) {
                dis++;
                printf("DISAGREEMENT class=%s ref=%d batch=%d pk=", cls_name[cl[L]], r, res[L]); hexout(B[L].pk, 83);
                printf(" sig="); hexout(B[L].sig, 200); printf(" msg="); hexout(B[L].m, B[L].ml); printf("\n");
            }
        }
    }
    for (int c = 0; c < NCLS; c++) printf("%-30s %8ld items, reference accepts %8ld\n", cls_name[c], cnt[c], acc_ref[c]);
    printf("TOTAL %ld items, disagreements %ld\n", N, dis);
    return dis != 0;
}
