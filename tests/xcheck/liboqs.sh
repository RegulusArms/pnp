#!/bin/bash
# Builds the liboqs that the cross-check build (make xcheck) compares pnp's KEMs against: a pinned release, only the
# KEMs PNP Remote uses (sntrup761 standing in for sntrup1277, which liboqs lacks: sntrup.c runs both), static, without OpenSSL inside it (pnp-xcheck links OpenSSL separately for the hashes,
# ChaCha20, P-384, ML-DSA-87 and SLH-DSA). Never part of pnp itself or its package: pnp stays libc only.
#   tests/xcheck/liboqs.sh [DIR]    (default .oqs; make xcheck OQS=DIR)
# Needs git, cmake (CMAKE=path to choose one) and a C compiler. Downloads liboqs from GitHub.
set -euo pipefail
OQS_VERSION=0.16.0
KEMS="KEM_frodokem_1344_shake;KEM_classic_mceliece_8192128;KEM_ml_kem_1024;KEM_ntruprime_sntrup761"
DIR=${1:-.oqs}
MARK="VERSION-$OQS_VERSION-$(printf %s "$KEMS" | sha256sum | cut -c1-12)" # a new KEM list rebuilds
if [[ -f $DIR/build/lib/liboqs.a && -f $DIR/$MARK ]]; then
    echo "liboqs $OQS_VERSION already built in $DIR"
    exit 0
fi
rm -rf "$DIR"
git clone -q --depth 1 --branch "$OQS_VERSION" https://github.com/open-quantum-safe/liboqs.git "$DIR/src"
${CMAKE:-cmake} -S "$DIR/src" -B "$DIR/build" -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
    -DOQS_MINIMAL_BUILD="$KEMS" \
    -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=OFF -DCMAKE_BUILD_TYPE=Release >/dev/null
${CMAKE:-cmake} --build "$DIR/build" -j"$(nproc)" >/dev/null
touch "$DIR/$MARK"
echo "liboqs $OQS_VERSION built in $DIR"
