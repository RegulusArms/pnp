#!/bin/bash
# Tests of the cross-check build (make xcheck-test; src/xcheck.c): build/pnp-xcheck-test makes identities, a bundle,
# a drop bundle and packages, and decrypts them, with every result also computed by liboqs and OpenSSL; then each
# comparison is made to fail in turn (PNP_TEST_XCHECK_BREAK=NAME makes pnp's side of that one look different) and
# the run must stop, with nothing written. Also checks that build/pnp-test's packages (no cross-check) open in the
# cross-check build and the other way round: the same format.
set -uo pipefail
cd "$(dirname "$0")/../.."
X="$PWD/build/pnp-xcheck-test"
N="$PWD/build/pnp-test"
fails=0
check() {
    if eval "$1"; then echo "PASS $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi
}
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export PNP_TEST_NO_RDSEED=1 PNP_TEST_VM=
head -c $((8 << 20)) /dev/urandom >"$T/rng"
export PNP_TEST_HWRNG="$T/rng"
mkdir -p "$T/a" "$T/b"
as() { local who=$1 bin=$2; shift 2; (cd "$T/$who" && XDG_STATE_HOME="$T/$who/state" "$bin" "$@"); }
size_of() { stat -c %s "$1"; }

check '"$X" -V | grep -q "^cross-check build: PNP Remote also computed by liboqs 0.16.0, OpenSSL 3\."' \
    "-V names the libraries the cross-check build compares with"
check 'as a "$X" -q --remote-identity Alice >/dev/null 2>"$T/err" && as b "$X" -q --remote-identity Bob >/dev/null 2>&1 &&
       cp "$T/a/Alice.pnp-id.pub" "$T/b/" && cp "$T/b/Bob.pnp-id.pub" "$T/a/" &&
       echo yes | as a "$X" -q --trust Bob.pnp-id.pub 2>/dev/null && echo yes | as b "$X" -q --trust Alice.pnp-id.pub 2>/dev/null' \
    "identities: P-384, ML-DSA-87 and SLH-DSA public keys from their private keys agree with OpenSSL's"
check 'as b "$X" -q --remote-keygen 2 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>"$T/err" &&
       BUN=$(cd "$T/b" && ls Bob-for-Alice-*.pnp-bundle) && cp "$T/b/$BUN" "$T/a/" &&
       as b "$X" -q --remote-drop 1 --identity Bob.pnp-id 2>/dev/null && DROP=$(cd "$T/b" && ls Bob-drop-*.pnp-drop) &&
       cp "$T/b/$DROP" "$T/a/"' \
    "a bundle and a drop bundle: every key set agrees with liboqs's from the same random bytes (and its hashes with OpenSSL's)"
BUN=$(cd "$T/b" && ls Bob-for-Alice-*.pnp-bundle)
DROP=$(cd "$T/b" && ls Bob-drop-*.pnp-drop)
head -c 1500000 /dev/urandom >"$T/a/msg"
check 'as a "$X" -q --to "$BUN" --identity Alice.pnp-id msg 2>"$T/err" && cp "$T/a/msg.pnp" "$T/b/" &&
       as b "$X" -q -d msg.pnp 2>"$T/err" && cmp -s "$T/a/msg" "$T/b/msg"' \
    "a paired package, made and opened with every step cross-checked (2 MiB container: two chunks)"
check 'as a "$N" -q --to "$DROP" --identity Alice.pnp-id -o n.pnp msg 2>/dev/null && cp "$T/a/n.pnp" "$T/b/" &&
       as b "$X" -q -d -o n.out n.pnp 2>"$T/err" && cmp -s "$T/a/msg" "$T/b/n.out" &&
       as a "$X" -q --to "$DROP" --identity Alice.pnp-id -o x.pnp msg 2>/dev/null && cp "$T/a/x.pnp" "$T/b/" &&
       as b "$N" -q -d -o x.out x.pnp 2>/dev/null && cmp -s "$T/a/msg" "$T/b/x.out"' \
    "the same format both ways: pnp's package opens in the cross-check build, and the cross-check build's in pnp"

# each comparison made to fail: encrypting (to the drop bundle, whose key any number of packages may use)
for name in encaps-frodo encaps-mlkem encaps-mceliece encaps-p384 pkh keys-inner keys-bind keys-outer stream-inner \
    stream-outer seal-inner seal-outer stag-inner stag-outer tag-inner tag-outer digest sign; do
    rm -f "$T/a/br.pnp"
    check 'PNP_TEST_XCHECK_BREAK=$name as a "$X" -q --to "$DROP" --identity Alice.pnp-id -o br.pnp msg 2>"$T/err"; r=$?
           ((r != 0)) && grep -q "cross-check failed" "$T/err" && [[ ! -e "$T/a/br.pnp" ]]' \
        "encrypting, $name made to differ: pnp-xcheck stops, no package"
done
# and decrypting (the drop key stays: each check reads the same package)
as a "$X" -q --to "$DROP" --identity Alice.pnp-id -o d.pnp msg 2>/dev/null && cp "$T/a/d.pnp" "$T/b/"
for name in pkh-frodo pkh-mlkem pkh-mceliece decaps-frodo decaps-mlkem decaps-mceliece decaps-p384 keys-inner keys-bind \
    keys-outer stag-inner stag-outer stream-inner stream-outer tag-inner tag-outer digest verify; do
    rm -f "$T/b/d.out"
    check 'PNP_TEST_XCHECK_BREAK=$name as b "$X" -q -d -o d.out d.pnp 2>"$T/err"; r=$?
           ((r != 0)) && grep -q "cross-check failed" "$T/err" && [[ ! -e "$T/b/d.out" ]]' \
        "decrypting, $name made to differ: pnp-xcheck stops, nothing written"
done
check 'as b "$X" -q -d -o d.out d.pnp 2>/dev/null && cmp -s "$T/a/msg" "$T/b/d.out"' \
    "with nothing made to differ, the same package opens"
check 'before=$(ls "$T/b" | wc -l) &&
       ! PNP_TEST_XCHECK_BREAK=keygen as b "$X" -q --remote-keygen 1 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>"$T/err" &&
       grep -q "cross-check failed: a key pair" "$T/err" && (($(ls "$T/b" | wc -l) == before))' \
    "a key set made to differ from liboqs's: no bundle"
check '! PNP_TEST_XCHECK_BREAK=identity as b "$X" -q --remote-identity Eve 2>"$T/err" && grep -q "cross-check failed" "$T/err" &&
       [[ ! -e "$T/b/Eve.pnp-id" ]]' \
    "an identity's keys made to differ from OpenSSL's: no identity"

echo
if ((fails)); then
    echo "$fails check(s) failed"
    exit 1
fi
echo "All checks passed"
