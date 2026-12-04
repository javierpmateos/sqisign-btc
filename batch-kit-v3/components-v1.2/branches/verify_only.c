// Verifies records [from, to) of dataset.txt ("pkhex sighex msghex" per line) with the official API.
// Used under coverage to isolate the verification path (no keygen, no signing in this process).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sig.h>
#include <api.h>

static int unhex(unsigned char *o, const char *h, size_t max) {
    size_t n = strlen(h) / 2; if (n > max) return -1;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (unsigned char)v; }
    return (int)n;
}
int main(int argc, char **argv) {
    int from = atoi(argv[1]), to = atoi(argv[2]), repeat = argc > 3 ? atoi(argv[3]) : 1;
    FILE *f = fopen("dataset.txt", "r"); char pkh[512], sgh[1024], mh[256];
    int i = 0, ok = 0, n = 0;
    while (fscanf(f, "%511s %1023s %255s", pkh, sgh, mh) == 3) {
        if (i >= from && i < to) {
            unsigned char pk[CRYPTO_PUBLICKEYBYTES], sg[CRYPTO_BYTES], m[128];
            unhex(pk, pkh, sizeof pk); unhex(sg, sgh, sizeof sg); int ml = unhex(m, mh, sizeof m);
            for (int r = 0; r < repeat; r++) { ok += sqisign_verify(sg, CRYPTO_BYTES, m, ml, pk) == 0; n++; }
        }
        i++;
    }
    printf("verified %d/%d\n", ok, n);
    return ok != n;
}
