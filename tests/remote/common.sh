# Shared by PNP Remote's test parts (tests/remote/*.sh, docs/remote.md): sourced by each part after tests/run.sh,
# which provides check, no_parts, $PNP, $T and $GUARD. Each part runs on its own (in its own process, on its own CI
# runner under the sanitizers), so each makes the identities and bundles it needs. Alice, Bob and Carol each have
# their own folder and state folder (trusted identities, spent keys). Key generation (~1.5 s per key set) and
# signing (~5 s per package) are slow by design, so bundles are small and packages few.

RD="$T/remote"
rm -rf "$RD" && mkdir -p "$RD"/{a,b,c}
as() { local who=$1; shift; (cd "$RD/$who" && XDG_STATE_HOME="$RD/$who/state" "$PNP" "$@"); }
size_of() { stat -c %s "$1"; }
flip_byte() { # $1 file, $2 offset: the byte there inverted (always a change, whatever it was)
    local b; b=$(od -An -tu1 -j "$2" -N 1 "$1" | tr -d " ")
    printf "\\$(printf %03o $((255 - b)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
hexof() { od -An -v -tx1 "$@" | tr -d " \n"; } # a file (or standard input) as one line of hex: keys can hold any byte
SET=1390265  # one key set: McEliece 1357824 + FrodoKEM 21520 + ML-KEM 1568 + HQC 7237 + sntrup1277 2067 + P-384 49
SLOT=67227   # its slot: 4 public-key hashes (128) + McEliece 17704 + FrodoKEM 43088 + ML-KEM 3168 + HQC 32 + sntrup1277 3059 + P-384 48
SIG=34515    # a composite signature: ECDSA P-384 96 + ML-DSA-87 4627 + SLH-DSA-SHAKE-256s 29792
BHDR=2880    # a public bundle's header (the owner's keys among it)
HDR=39825    # a package's clear header
ENV=77143    # a package's overhead beside its container n: clear header 39825 + sealed header 37286 + its two tags 32
RSIG=37306   # a signature file: 2791-byte header + composite signature
NOW=$(date -u +%Y-%m-%d)

# people: Alice, Bob and Carol's identities, each one's fingerprint in $RD/W/fp (hex) and $RD/W/words, and every
# public identity copied to the others' folders. Alice's messages from making hers go to $RD/a/made.
people() {
    as a --remote-identity Alice >"$RD/a/fp2" 2>"$RD/a/made" && as b -q --remote-identity Bob >"$RD/b/fp2" &&
        as c -q --remote-identity Carol >"$RD/c/fp2" || return 1
    local w v
    for w in a b c; do
        head -1 "$RD/$w/fp2" >"$RD/$w/fp" && tail -1 "$RD/$w/fp2" >"$RD/$w/words"
        for v in a b c; do
            [[ $v == "$w" ]] || cp "$RD/$w/"*.pnp-id.pub "$RD/$v/"
        done
    done
}
# trust WHO NAME...: WHO trusts NAME.pnp-id.pub from their folder
trust() { local who=$1 n; shift; for n; do echo yes | as "$who" -q --trust "$n.pnp-id.pub" 2>/dev/null || return 1; done; }
# bundle OWNER FOR [N] [options]: OWNER's bundle of N keys (default 1) for FOR, made in OWNER's folder (each
# person's folder is the first letter of their name, in lower case) and copied to FOR's; prints its path
bundle() {
    local o=$1 f=$2 n=${3:-1} od fd p
    shift $(($# < 3 ? $# : 3))
    od=$(echo "${o:0:1}" | tr A-Z a-z) fd=$(echo "${f:0:1}" | tr A-Z a-z)
    as "$od" -q --remote-keygen "$n" --identity "$o.pnp-id" --for "$f.pnp-id.pub" -o "$RD/$od" "$@" 2>/dev/null || return 1
    p=$(ls -t "$RD/$od"/"$o"-for-"$f"-*.pnp-bundle | head -1)
    [[ -d "$RD/$fd" ]] && cp "$p" "$RD/$fd/"
    echo "$p"
}
# the interactive mode in folder $1 with state $2, keys $3 (printf format); the screen goes to $T/tui.out
rtui() {
    # timeout: a guard, not a timing assumption. script(1) passes the end of input on only once (a Ctrl-D), so keys
    # out of step with the screens would otherwise leave pnp waiting forever instead of failing the check
    (cd "$1" && printf "$3" | TERM=xterm XDG_STATE_HOME="$2" PNP_TEST_MEDIA="$RD/media" timeout "$GUARD" script -qec "$PNP" \
        "$T/tui.out" >/dev/null 2>&1)
}
# Remote v1's files, retired: made by hand from their layouts in docs/remote-format.md (pnp no longer writes them)
v1_files() { # into folder $1
    mkdir -p "$1" && (
        cd "$1" || exit 1
        { printf 'PNPIK001\x00\x50\x00\x00\x03Old'; head -c 125 /dev/zero; } >old.pnp-id.pub
        { printf 'PNPIS001\x00\x50\x00\x00\x03Old'; head -c 189 /dev/zero; } >old.pnp-id
        for m in PNPRB001:old.pnp-bundle PNPRS001:old.pnp-bundle.key PNPRD001:old.pnp-drop PNPRC001:old.pnp \
                 PNPRA002:oldd.pnp PNPRG001:old.pnp-rsig PNPIU002:old.pnp-id-upgrade; do
            { printf %s "${m%%:*}"; head -c 30000 /dev/zero; } >"${m#*:}"
        done
        printf '%s\n' "-----BEGIN PNP PUBLIC IDENTITY-----" "Identity: PNP Remote, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s)" \
            "Name: Old" "" "AAAA" "-----END PNP PUBLIC IDENTITY-----" >old.txt
    )
}
retired() { grep -q "$1, refused: Remote v1 was retired in pnp 0.1.1-alpha.13" "$T/err" && grep -q "0.1.1-alpha.12 and earlier read it" "$T/err"; }
# Remote v2's files, retired the same way (docs/old/remote-v2-format.md): its magics on zeros, and its text form
v2_files() { # into folder $1
    mkdir -p "$1" && (
        cd "$1" || exit 1
        for m in PNPIK002:v2.pnp-id.pub PNPIS002:v2.pnp-id PNPRB002:v2.pnp-bundle PNPRS002:v2.pnp-bundle.key \
                 PNPRD002:v2.pnp-drop PNPRK002:v2.pnp-drop.key PNPRE002:v2.pnp PNPRG002:v2.pnp-rsig; do
            { printf %s "${m%%:*}"; head -c 30000 /dev/zero; } >"${m#*:}"
        done
        printf '%s\n' "-----BEGIN PNP PUBLIC IDENTITY-----" \
            "Identity: PNP Remote v2, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + Ed25519)" "Name: Old" "" "AAAA" \
            "-----END PNP PUBLIC IDENTITY-----" >v2.txt
    )
}
# Remote v3 files as 0.1.1-alpha.17 wrote them, before HQC: the magics and counts of today's, the sizes of then
# (src/remote.h RM_PRE_HQC_*: a key set 1383028, a slot 67163, a package n + 62722 with n at 25396)
pre_hqc_files() { # into folder $1
    mkdir -p "$1" && (
        cd "$1" || exit 1
        le32() { printf "\\$(printf %03o $(($1 & 255)))\\$(printf %03o $(($1 >> 8 & 255)))\\000\\000"; }
        { printf PNPRB003; head -c 24 /dev/zero; le32 1; } >old.pnp-bundle && truncate -s $((2880 + 1383028 + 34515)) old.pnp-bundle
        { printf PNPRS003; head -c 16 /dev/zero; le32 1; } >old.pnp-bundle.key && truncate -s $((96 + 1 + 67163)) old.pnp-bundle.key
        printf PNPRE003 >old.pnp && truncate -s 25396 old.pnp && { head -c 2 /dev/zero; printf "\\020"; head -c 5 /dev/zero; } >>old.pnp &&
            truncate -s $((62722 + 1048576)) old.pnp
    )
}
pre_hqc() { grep -q "$1, refused: Remote v3 took HQC-256 into its inner layer in pnp 0.1.2-alpha.0" "$T/err" && grep -q "0.1.1-alpha.17 reads it" "$T/err"; }
retired2() { grep -q "$1, refused: Remote v2 was retired in pnp 0.1.1-alpha.17" "$T/err" && grep -q "0.1.1-alpha.16 reads it" "$T/err"; }
