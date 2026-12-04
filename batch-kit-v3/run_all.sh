#!/bin/sh
# SQIsign-BTC v1.4.1, Sec. 6.10: end-to-end 8-lane vectorized verifier for SQIsign Round 3 (p324_3).
# Usage: sh run_all.sh <path to a nist-v3 checkout of the-sqisign>   [FUZZ=<items per seed> to also run the differential fuzzer]   (x86-64 with AVX-512 IFMA, gcc, cmake, python3)
set -e
S=$(cd "$1" && pwd); K=$(cd "$(dirname "$0")" && pwd)
grep -q "gluing_batch_compute" $S/src/hd/ref/lvlx/gluing.c || (cd $S && patch -p1 < $K/batch-split.patch)
cmake -S $S -B $S/build-batch -DSQISIGN_BUILD_TYPE=broadwell -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build $S/build-batch -j --target sqisign_p324_3_nistapi >/dev/null
INC="-I$S/src/common/generic/include -I$S/src/precomp/ref/p324_3/include -I$S/include -I$S/src/gf/sat64/include \
 -I$S/src/gf/sat64/p324_3/include -I$S/src/ec/ref/include -I$S/src/hd/ref/include -I$S/src/hd/ref/lvlx \
 -I$S/src/mp/ref/include -I$S/src/verification/ref/include"
DEF="-DRADIX_64 -DSQISIGN_BUILD_TYPE_BROADWELL -DSQISIGN_GF_IMPL_SAT64 -DSQISIGN_VARIANT=p324_3 -DTARGET_AMD64 -DNDEBUG -DHAVE_UINT128"
LIBS=$(find $S/build-batch/src -name "*.a" | grep -E "p324_3|common_sys" | grep -v test | tr '\n' ' ')
cd $K/batchv && cp ../raw/dataset.txt .
gcc -O3 -march=native -std=gnu11 $DEF $INC test_batch.c -o test_batch -Wl,--start-group $LIBS -Wl,--end-group -lm
gcc -O3 -march=native -std=gnu11 $DEF $INC prof_batch.c -o prof_batch -Wl,--start-group $LIBS -Wl,--end-group -lm
gcc -O1 -g -DFP8_BOUNDS -march=native -std=gnu11 $DEF $INC bounds_main.c -o bounds_check -Wl,--start-group $LIBS -Wl,--end-group -lm 2>/dev/null
echo "== bound checker (worst-case bounds of every 8-lane operation)"; ./bounds_check
echo "== correctness against the reference + timing (15 alternating rounds, pinned to core 1)"; taskset -c 1 ./test_batch 15
echo "== profile of the vectorized verifier"; taskset -c 1 ./prof_batch
gcc -O3 -march=native -std=gnu11 $DEF $INC fuzz.c -o fuzz -Wl,--start-group $LIBS -Wl,--end-group -lm
if [ -n "$FUZZ" ]; then for s in 11 12 13 14 15 16 17 18; do echo "== differential fuzz, seed $s"; taskset -c 1 ./fuzz $s $FUZZ | tail -15; done; fi
# Paper run: FUZZ=125000 (8 x 125,000 = 1,000,000 inputs, ~7 min per seed); outputs in raw/fuzz/
