#define main main_unused
#include "test_batch.c"
#undef main
int main(void) {
    item_t *V = calloc(200, sizeof(item_t)); FILE *f = fopen("dataset.txt", "r"); char a[512], b[1024], c[512]; int n = 0;
    while (n < 200 && fscanf(f, "%511s %1023s %511s", a, b, c) == 3) { unhex(V[n].pk, a); unhex(V[n].sig, b); V[n].ml = unhex(V[n].m, c); n++; }
    lane_t *Ln = aligned_alloc(64, 8 * sizeof(lane_t)); int *r = calloc(200, sizeof(int));
    run_batch(V, n, r, Ln); uint64_t S[11] = {0};
    for (int rep = 0; rep < 5; rep++) {
        memset(BT, 0, sizeof BT); bt_on = 1; run_batch(V, n, r, Ln); bt_on = 0;
        for (int i = 1; i <= 10; i++) S[i] += BT[i] - BT[i-1];
    }
    const char *nm[11] = {"", "decode + prechecks (scalar)", "basis E_pk (8-lane)", "ladder + 1D chain (8-lane)",
        "normalize E_chall (scalar)", "bases E_chall, E_aux (8-lane)", "bi-scalar + kernel + gluing prep (scalar)",
        "gluing ladders (8-lane)", "rest of gluing + setup (scalar)", "195 generic steps (8-lane)", "splitting + hash (scalar)"};
    double tot = 0; for (int i = 1; i <= 10; i++) tot += S[i];
    for (int i = 1; i <= 10; i++) printf("%-42s %.3f Mcyc/sig  %4.1f%%\n", nm[i], S[i] / 5.0 / n / 1e6, 100.0 * S[i] / tot);
    printf("total %.3f Mcyc/sig\n", tot / 5.0 / n / 1e6);
    memset(BS, 0, sizeof BS); memset(BT, 0, sizeof BT); bt_on = 1; for (int rep = 0; rep < 5; rep++) run_batch(V, n, r, Ln); bt_on = 0;
    double k = 5.0 * n * 1e6;
    printf("  traces %.3f | bisc8 x2 %.3f | ec_mul fallback + checks %.3f | gluing prep (normalise, 1 inversion) %.3f | copies etc %.3f Mcyc/sig\n",
        (BS[0] - BT[5]) / k, (BS[1] - BS[0]) / k, (BS[2] - BS[1]) / k, BS[5] / k, ((BT[6] - BS[2]) - (double)BS[5]) / k);
    memset(BR, 0, sizeof BR); bt_on = 1; for (int rep = 0; rep < 5; rep++) run_batch(V, n, r, Ln); bt_on = 0;
    printf("  gluing_compute %.3f | generic setup %.3f | splitting %.3f | hash %.3f Mcyc/sig\n", BR[0]/k, BR[1]/k, BR[2]/k, BR[3]/k);
    return 0;
}
