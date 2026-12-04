#!/bin/sh
# Batch verification (Sec. 6.10): capture real chain states from the reference code, run the 8-lane port,
# check exactness and time it.  Needs an x86 CPU with AVX-512 IFMA, gcc, cmake, python3, OpenSSL dev headers.
# Usage: sh run_all.sh <path to a nist-v3 checkout of the-sqisign>
set -e
S=$(cd "$1" && pwd); K=$(cd "$(dirname "$0")" && pwd); W=$K/work; mkdir -p $W
grep -q "THETA_CHAIN_DUMP" $S/src/hd/ref/lvlx/theta_isogenies.c || (cd $S && patch -p1 < $K/capture-hooks.patch)
cmake -S $S -B $S/build-batch -DSQISIGN_BUILD_TYPE=broadwell -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build $S/build-batch -j --target sqisign_p324_3_nistapi >/dev/null
libs=$(find $S/build-batch/src -name "*.a" | grep -E "p324_3|common_sys" | grep -v test | tr '\n' ' ')
cd $W && cp $K/raw/dataset.txt . && cp $K/chain/*.py $K/chain/*.c $K/chain/*.h .
gcc -O2 -DSQISIGN_BUILD_TYPE_BROADWELL -DSQISIGN_GF_IMPL_SAT64 -DRADIX_64 -DSQISIGN_VARIANT=p324_3 \
    -I$S/include -I$S/src/nistapi/p324_3 $K/branches/verify_only.c -o verify_hooked \
    -Wl,--start-group $libs -Wl,--end-group -lm -lcrypto
rm -f chain.bin glue.bin phases.txt glue_t.txt
THETA_CHAIN_DUMP=chain.bin GLUE_DUMP=glue.bin taskset -c 1 ./verify_hooked 0 200 1
THETA_CHAIN_T=phases.txt GLUE_T=glue_t.txt taskset -c 1 ./verify_hooked 0 200 2
python3 chain_io.py convert && python3 glue_io.py convert
gcc -O3 -march=native test_chain8.c -o test_chain8 && gcc -O3 -march=native test_glue8.c -o test_glue8
gcc -O3 -march=native bench_ops.c -o bench_ops
taskset -c 1 ./test_chain8 5 && python3 chain_io.py check
taskset -c 1 ./test_glue8 && python3 glue_io.py check
python3 neg_test.py && ./test_chain8 1 | head -1; mv chain_in.good chain_in.bin
taskset -c 1 ./bench_ops; python3 strategy.py
python3 - <<'PY'
import statistics as st
r=[list(map(int,l.split())) for l in open('phases.txt')][200:]
g=[list(map(int,l.split())) for l in open('glue_t.txt')][200:]
print('reference phases (Mcyc): gluing %.3f, generic %.3f, splitting %.3f; gluing ladders %.3f' % tuple(
    [st.median(x[i] for x in r)/1e6 for i in (1,2,3)] + [st.median(x[0] for x in g)/1e6]))
PY
