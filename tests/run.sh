#!/usr/bin/env bash
# pnp's test suite: make test runs it (it needs build/pnp, build/pnp-test, build/test_health, build/test_mac,
# build/test_kdf and build/xorcheck, and script(1) from bsdutils for the interactive mode).
# The tests run build/pnp-test, the same program with test hooks: PNP_TEST_HWRNG points /dev/hwrng at a file or FIFO
# and PNP_TEST_NO_RDSEED turns RDSEED off (src/rng.c), so they give the same results on every machine, with or
# without hardware random sources; PNP_TEST_VM says whether to act as a virtual machine (src/rng.c);
# PNP_TEST_MEMINFO replaces /proc/meminfo (src/protect.c); PNP_TEST_NOW fakes today's date, --test-setup runs a whole
# meeting in one process, PNP_TEST_COURIER_LIE makes a courier lie, PNP_TEST_CHEAT / PNP_TEST_SPLITS / PNP_TEST_KEEP_SLOT
# make a signer cheat, PNP_TEST_STICKS points the interactive mode at stick files (src/group.c, gmeet.c, courier.c,
# uss.c, tui.c); PNP_TEST_MEDIA replaces /media/$USER and PNP_TEST_FDS lists
# the files still open on quitting (src/tui.c); PNP_TEST_PROGRESS draws the progress line at once (src/progress.c). They don't touch the real /dev/hwrng or drives. PNP_SANITIZE=1 (make
# sanitize) skips the one check AddressSanitizer makes meaningless.
#
# The suite is in parts, each in its own process with its own temporary folder, so they run side by side:
#   tests/run.sh                 every part, up to PNP_TEST_JOBS at a time (default: one per CPU); their output is
#                                printed in order once all are done, each part's time in its heading
#   tests/run.sh PART...         just those parts, one after another, output as it goes
# Parts: unit (the unit test programs), core (tests/core.sh: files, keys, the interactive mode, crash safety), hidden
# (tests/hidden.sh), group (tests/group.sh), PNP Remote in seven self-contained parts (tests/remote/: remote-ids
# identities, trust and retired v1 files; remote-pkg bundles and packages; remote-drop drop bundles and notices;
# remote-sign signatures; remote-tui the interactive mode; remote-layers the layer processes; remote-cyl its state on
# a code cylinder), build (the fuzz harnesses on their seeds, constant time,
# hardening, no test hooks in build/pnp).
set -uo pipefail
cd "$(dirname "$0")/.."
B="$PWD/build"
PNP="$B/pnp-test"
PARTS=(unit core hidden group remote-ids remote-pkg remote-drop remote-sign remote-tui remote-layers remote-cyl build)

if (($# == 0)); then
    # every part side by side (or those PNP_TEST_PARTS names, as make sanitize SAN_PARTS=... gives it: CI splits the
    # sanitizer run into jobs that way); the longest (the interactive mode's and packages' Remote parts) start first
    if [[ -n ${PNP_TEST_PARTS:-} ]]; then
        read -ra PARTS <<<"$PNP_TEST_PARTS"
        for p in "${PARTS[@]}"; do
            [[ " unit core hidden group remote-ids remote-pkg remote-drop remote-sign remote-tui remote-layers remote-cyl build " == *" $p "* ]] ||
                { echo "no such part: $p"; exit 2; }
        done
    fi
    L="$(mktemp -d)"
    trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$L"' EXIT
    width=${PNP_TEST_JOBS:-$(nproc 2>/dev/null || echo 1)}
    for p in remote-tui remote-pkg remote-drop remote-layers remote-cyl group remote-sign remote-ids unit core hidden build; do
        [[ " ${PARTS[*]} " == *" $p "* ]] || continue
        while (($(jobs -rp | wc -l) >= width)); do wait -n; done
        (
            start=$SECONDS
            PNP_TEST_RESULT="$L/$p.fails" "$PWD/tests/run.sh" "$p" >"$L/$p.out" 2>&1
            echo "$p $((SECONDS - start))" >"$L/$p.time"
        ) &
    done
    wait
    fails=0
    for p in "${PARTS[@]}"; do
        echo "--- part $p ($(cut -d' ' -f2 "$L/$p.time" 2>/dev/null || echo ?) s)"
        cat "$L/$p.out"
        if [[ -s "$L/$p.fails" ]]; then
            fails=$((fails + $(cat "$L/$p.fails")))
        else
            echo "FAIL part $p stopped before the end"
            fails=$((fails + 1))
        fi
    done
    echo
    if ((fails)); then echo "$fails check(s) failed"; exit 1; fi
    echo "All checks passed"
    exit 0
fi

fails=0
# a check reached more than 60 s after the one before is marked SLOW (with its setup), so a stall shows in the log
last_check=$SECONDS
check() {
    if eval "$1"; then echo "PASS $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi
    if ((SECONDS - last_check > 60)); then echo "SLOW $((SECONDS - last_check)) s up to the check above"; fi
    last_check=$SECONDS
}

T="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null; chmod -R u+rwX "$T"; rm -rf "$T"' EXIT
export PNP_TEST_NO_RDSEED=1
export XDG_STATE_HOME="$T/state" # the interactive mode remembers key drives here, not in your home
export PNP_TEST_VM= # a physical machine, even when the tests run in one (CI runners are virtual machines)
head -c $((8 << 20)) /dev/urandom >"$T/rng"         # the fake hardware source: 8 MiB of random bytes
export PNP_TEST_HWRNG="$T/rng"

no_parts() { ! find "$T" -name '*.pnp-part' | grep -q .; }
fresh() { rm -rf "$T/w" && mkdir "$T/w"; }
# helpers the parts share
flip() { # flip one bit of byte $2 of file $1
    local b
    b=$(od -An -tu1 -j "$2" -N1 "$1" | tr -d ' ')
    printf "$(printf '\\%03o' $((b ^ 1)))" | dd of="$1" bs=1 seek="$2" conv=notrunc status=none
}
rbyte() { # $1 key, $2 container, $3 byte i of the range (the file, then the tag): its place in the container file
    local off n
    off=$(od -An -tu8 -j 24 -N8 "$1" | tr -d ' ') && n=$(($(stat -c %s "$2") - 24))
    echo $((24 + (off + $3) % n))
}
printf 'correct horse battery staple\n' >"$T/pass"
printf 'correct horse battery staple\r\n' >"$T/pass-crlf"
printf 'wrong horse battery staple\n' >"$T/wrong"
: >"$T/empty"
P8=(--protect --kdf-memory 8 --passphrase-file "$T/pass")
# timeout: a guard around each run of the interactive mode, not a timing assumption (script(1) passes the end of
# input on only once, so keys out of step with the screens would leave pnp waiting forever instead of failing the
# check). Generous, so that a slow sanitizer build on a busy machine never trips it.
GUARD=600
tui() { # $1: the keys to press (printf format), in $T/tw with PNP_TEST_MEDIA $T/media; the screen goes to $T/tui.out
    (cd "$T/tw" && printf "$1" | TERM=xterm PNP_TEST_MEDIA="$T/media" timeout "$GUARD" script -qec "$PNP" "$T/tui.out" >/dev/null 2>&1)
}
R="$PWD"

part_unit() {
    # --- the health tests (unit tests of src/rng.c's SP 800-90B tests)
    "$B/test_health" || fails=$((fails + $?))
    # --- the integrity check's MAC (unit tests of src/mac.c)
    "$B/test_mac" || fails=$((fails + $?))
    # --- --protect's hashes and cipher (unit tests of src/kdf.c, blake2b.c, chacha20.c, protect.c)
    "$B/test_kdf" || fails=$((fails + $?))
    # --- the group signature's hash family and parameters (unit tests of src/uss.c)
    "$B/test_uss" || fails=$((fails + $?))
    # --- PNP Remote's primitives (unit tests of src/keccak.c, ...)
    "$B/test_pq" || fails=$((fails + $?))
}

part_build() {
    # --- the fuzz harnesses (tests/fuzz/), run once on their seeds: they build and pass here (make fuzz-run fuzzes)
    tests/fuzz/seeds.sh "$PNP" "$T/seeds" >/dev/null
    for f in header keys passfile verify group kill courier remote; do
        check '"$B/fuzz/replay_$f" "$T/seeds/$f"/* >/dev/null' "fuzz harness $f passes on its seeds"
    done

    # --- constant time (docs/constant-time.md): the MAC's arithmetic, which runs on the secret key and the plaintext,
    # compiles to no conditional jumps at any optimisation level, in whichever of its functions the compiler keeps
    # (load's loop runs over a public length, so it's left out)
    for opt in -O1 -O2 -O3 -Os; do
        ${CC:-cc} -std=c11 $opt -Isrc -c src/mac.c -o "$T/mac.o" && objdump -d --no-show-raw-insn "$T/mac.o" >"$T/mac.s"
        check 'awk "/^[0-9a-f]+ <(block|canon|add|mul)>:/{f=1;n++;next} /^[0-9a-f]+ </{f=0} f && /\tj[a-z]+ /{j++}
                   END{exit !(n >= 1 && j == 0)}" "$T/mac.s"' \
            "constant time: the MAC's arithmetic has no conditional jumps ($opt)"
    done

    # the group signature's parities run on the secret A and h_K(M): no conditional jumps either
    for opt in -O1 -O2 -O3 -Os; do
        ${CC:-cc} -std=c11 $opt -Isrc -c src/uss.c -o "$T/uss.o" && objdump -d --no-show-raw-insn "$T/uss.o" >"$T/uss.s"
        check 'awk "/^[0-9a-f]+ <(parity64)>:/{f=1;n++;next} /^[0-9a-f]+ </{f=0} f && /\tj[a-z]+ /{j++}
                   END{exit !(n >= 1 && j == 0)}" "$T/uss.s"' \
            "constant time: the signature hash's parities have no conditional jumps ($opt)"
    done

    # --- the outer layer's Keccak-free path (src/rlayer_outer.c, docs/remote.md): neither its own steps nor what they
    # call (sntrup1277, P-384, SHA-2, BLAKE2b, the random sources) refer to Keccak. Classic McEliece (SHAKE inside) and
    # rlayer.c (the inner combiner) are left out; test builds trap the rest at run time (keccak.c, tests/remote/pkg.sh)
    : >"$T/outer.nm"
    for f in rlayer_outer sntrup p384 sha512 blake2b rng; do
        ${CC:-cc} -std=c11 -O2 -Isrc -Ibuild -c "src/$f.c" -o "$T/$f.o" && nm -u "$T/$f.o" >>"$T/outer.nm"
    done
    check 'grep -q pnp_blake2b_init "$T/outer.nm" && ! grep -E "pnp_keccak_|pnp_shake|pnp_sha3_" "$T/outer.nm"' \
        "the outer layer's own steps, sntrup1277, P-384, SHA-2, BLAKE2b and the random sources refer to no Keccak"

    # --- hardening (Makefile): what the compiler offers is in the binary
    objdump -T "$B/pnp" >"$T/syms"; readelf -d "$B/pnp" >"$T/dyn"; readelf -lW "$B/pnp" >"$T/segs"; readelf -n "$B/pnp" >"$T/notes"
    check 'grep -q "__[a-z_]*_chk" "$T/syms" && grep -q "BIND_NOW" "$T/dyn" && grep -q "GNU_RELRO" "$T/segs" &&
           ! grep "GNU_STACK" "$T/segs" | grep -q "RWE"' \
        "the binary has _FORTIFY_SOURCE checks, full RELRO and a non-executable stack"
    # CET marks a binary only if every object linked in has it, the C library's start-up files included: so it's
    # required where a trivial program built with -fcf-protection gets it (Ubuntu), not where it can't (Debian's)
    printf 'int main(void) { return 0; }\n' >"$T/cet.c"
    if [[ $(uname -m) == x86_64 && -z "${PNP_SANITIZE:-}" ]] && ${CC:-cc} -fcf-protection "$T/cet.c" -o "$T/cet" 2>/dev/null &&
        readelf -n "$T/cet" >"$T/cet.notes" && grep -q "IBT, SHSTK" "$T/cet.notes"; then
        check 'grep -q "IBT, SHSTK" "$T/notes"' "the binary is marked for CET (indirect-branch tracking, shadow stack)"
    else
        echo "SKIP CET check (this toolchain's start-up files aren't built for CET)"
    fi

    # --- the shipped binary has no test hooks
    check 'grep -qa PNP_TEST_HWRNG "$B/pnp-test" && ! grep -qa PNP_TEST_ "$B/pnp"' \
        "the test hooks are only in the test build, not in build/pnp"
    # (the sanitizers' runtime libraries are allowed in their build, which is never shipped)
    check 'readelf -d "$B/pnp" | grep -q "NEEDED.*libc.so" && ! readelf -d "$B/pnp" | grep NEEDED | grep -v "libc.so\|libm.so" |
           grep -qv "libasan\|libubsan\|libstdc++\|libgcc_s"' \
        "build/pnp needs only libc (and libm): no OpenSSL or liboqs, which only the cross-check build (make xcheck) links"
}

for part in "$@"; do
    case "$part" in
    unit | build) "part_$part" ;;
    core | hidden) source "$R/tests/$part.sh" ;;
    remote-ids | remote-pkg | remote-drop | remote-sign | remote-tui | remote-layers | remote-cyl) source "$R/tests/remote/${part#remote-}.sh" ;;
    group) cd "$T" && source "$R/tests/group.sh" ;;
    *) echo "run.sh: no part called $part (parts: ${PARTS[*]})" >&2 && exit 2 ;;
    esac
    cd "$R"
done

[[ -n "${PNP_TEST_RESULT:-}" ]] && echo "$fails" >"$PNP_TEST_RESULT"
echo
if ((fails)); then echo "$fails check(s) failed"; exit 1; fi
echo "All checks passed"
