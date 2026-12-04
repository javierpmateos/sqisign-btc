#define main main_unused
#include "test_batch.c"
#undef main
int main(void) {
    item_t *V = calloc(200, sizeof(item_t)); FILE *f = fopen("dataset.txt", "r"); char a[512], b[1024], c[512]; int n = 0;
    while (n < 200 && fscanf(f, "%511s %1023s %511s", a, b, c) == 3) { unhex(V[n].pk, a); unhex(V[n].sig, b); V[n].ml = unhex(V[n].m, c); n++; }
    lane_t *Ln = aligned_alloc(64, 8 * sizeof(lane_t)); int r[200];
    run_batch(V, 24, r, Ln); int acc = 0; for (int i = 0; i < 24; i++) acc += r[i];
    printf("bound checker: %d/24 accepted; %ld checks, %ld violations\n", acc, fp8_bound_checks, fp8_bound_fails);
    return fp8_bound_fails != 0;
}
