#!/bin/bash
# Builds the liboqs that the cross-check build (make xcheck) compares pnp's KEMs against: a pinned release, only the
# three KEMs PNP Remote uses, static, without OpenSSL inside it (pnp-xcheck links OpenSSL separately for the hashes,
# ChaCha20, X25519, Ed25519 and SLH-DSA). Never part of pnp itself or its package: pnp stays libc only.
#   tests/xcheck/liboqs.sh [DIR]    (default .oqs; make xcheck OQS=DIR)
# Needs git, cmake (CMAKE=path to choose one) and a C compiler. Downloads liboqs from GitHub.
set -euo pipefail
OQS_VERSION=0.16.0
DIR=${1:-.oqs}
if [[ -f $DIR/build/lib/liboqs.a && -f $DIR/VERSION-$OQS_VERSION ]]; then
    echo "liboqs $OQS_VERSION already built in $DIR"
    exit 0
fi
rm -rf "$DIR"
git clone -q --depth 1 --branch "$OQS_VERSION" https://github.com/open-quantum-safe/liboqs.git "$DIR/src"
${CMAKE:-cmake} -S "$DIR/src" -B "$DIR/build" -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
    -DOQS_MINIMAL_BUILD="KEM_frodokem_1344_shake;KEM_classic_mceliece_8192128;KEM_ml_kem_1024" \
    -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=OFF -DCMAKE_BUILD_TYPE=Release >/dev/null
${CMAKE:-cmake} --build "$DIR/build" -j"$(nproc)" >/dev/null
touch "$DIR/VERSION-$OQS_VERSION"
echo "liboqs $OQS_VERSION built in $DIR"
