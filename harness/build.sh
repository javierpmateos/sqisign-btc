#!/bin/sh
set -e
S=${S:-$HOME/sqisign-btc/the-sqisign}; B=$S/build-rel/src
gcc ${EXTRA_CFLAGS} -O2 -std=gnu11 -DNDEBUG -DENABLE_SIGN -DSQISIGN_BUILD_TYPE_BROADWELL -DSQISIGN_GF_IMPL_SAT64 -DRADIX_64 -DHAVE_UINT128 -DTARGET_AMD64 -DSQISIGN_VARIANT=p324_3 \
 -I$S/include -I$S/src/nistapi/p324_3 fieldtest.c -o fieldtest \
 $B/libsqisign_p324_3_nistapi.a $B/libsqisign_p324_3.a $B/signature/ref/p324_3/libsqisign_signature_p324_3.a $B/verification/ref/p324_3/libsqisign_verification_p324_3.a \
 $B/id2iso/ref/p324_3/libsqisign_id2iso_p324_3.a $B/quaternion/ref/p324_3/libsqisign_quaternion_p324_3.a $B/hd/ref/p324_3/libsqisign_hd_p324_3.a \
 $B/ec/ref/p324_3/libsqisign_ec_p324_3.a $B/gf/broadwell/p324_3/libsqisign_gf_p324_3.a $B/mp/ref/p324_3/libsqisign_mp_p324_3.a \
 $B/precomp/ref/p324_3/libsqisign_precomp_p324_3.a $B/common/generic/libsqisign_common_sys.a ${CRYPTO_LIB:--lcrypto} -lm -flto=auto
