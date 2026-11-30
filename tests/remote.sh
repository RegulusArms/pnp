# PNP Remote v1 (docs/remote.md): identities, trust, key bundles, remote packages, written with --remote-format 1 (v2
# is tests/remote2.sh; the interactive mode here makes v2 identities, and Bob v1 bundles for them). Sourced by tests/run.sh, which
# provides check, $PNP, $B and $T. Alice, Bob and Carol each have their own state folder (trusted identities,
# spent keys); Bob makes bundles for Alice, Alice sends him packages. Key generation (~1.5 s per key set) and
# signing (~5 s per package) are slow by design, so the bundles are small and the packages few.

RD="$T/remote"
rm -rf "$RD" && mkdir -p "$RD"/{a,b,c}
as() { local who=$1; shift; (cd "$RD/$who" && XDG_STATE_HOME="$RD/$who/state" "$PNP" "$@"); }
size_of() { stat -c %s "$1"; }
flip_byte() { # $1 file, $2 offset: the byte there inverted (always a change, whatever it was)
    local b; b=$(od -An -tu1 -j "$2" -N 1 "$1" | tr -d " ")
    printf "\\$(printf %03o $((255 - b)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
SET=1380912  # one key set: McEliece 1357824 + FrodoKEM 21520 + ML-KEM 1568
SLOT=64056   # its slot: 3 public-key hashes (96) + 17704 + 43088 + 3168
SIG=29792    # an SLH-DSA-SHAKE-256s signature
PKG_HDR=23508

# ---- identities
check 'as a --remote-format 1 --remote-identity Alice >"$RD/a/fp2" 2>"$T/err" && as b -q --remote-format 1 --remote-identity Bob >"$RD/b/fp2" &&
       as c -q --remote-format 1 --remote-identity Carol >"$RD/c/fp2" &&
       for w in a b c; do head -1 "$RD/$w/fp2" >"$RD/$w/fp"; done &&
       [[ $(head -c 8 "$RD/a/Alice.pnp-id") == PNPIS001 && $(head -c 8 "$RD/a/Alice.pnp-id.pub") == PNPIK001 ]] &&
       [[ $(stat -c %a "$RD/a/Alice.pnp-id") == 600 && $(stat -c %a "$RD/a/Alice.pnp-id.pub") == 644 ]] &&
       [[ $(size_of "$RD/a/Alice.pnp-id") == 205 && $(size_of "$RD/a/Alice.pnp-id.pub") == 141 ]] &&
       grep -Eq "^([0-9a-f]{4} ){15}[0-9a-f]{4}$" "$RD/a/fp" && grep -q "identity key from" "$T/err"' \
    "--remote-identity --remote-format 1: a private identity (PNPIS001, 600) and a public one (PNPIK001, 644), and a 256-bit fingerprint in 16 groups"
check '[[ $(as a --fingerprint Alice.pnp-id.pub | head -1) == "identity Alice (v1 fingerprint): $(cat "$RD/a/fp")" ]] &&
       [[ $(as a --fingerprint Alice.pnp-id | head -1) == "identity Alice (v1 fingerprint): $(cat "$RD/a/fp")" ]] &&
       [[ $(as a --fingerprint Alice.pnp-id | tail -1) == "in words: $(tail -1 "$RD/a/fp2")" ]]' \
    "--fingerprint gives the same fingerprint (and its version, and its words) from the public and the private identity"
check '! as a -q --remote-format 1 --remote-identity Alice 2>/dev/null' "--remote-identity doesn't replace an identity (without -f)"
cp "$RD/a/Alice.pnp-id.pub" "$RD/b/" && cp "$RD/b/Bob.pnp-id.pub" "$RD/a/" && cp "$RD/c/Carol.pnp-id.pub" "$RD/b/"
cp "$RD/c/Carol.pnp-id.pub" "$RD/a/" && cp "$RD/b/Bob.pnp-id.pub" "$RD/c/"

# ---- trust
check '! echo no | as b --trust Alice.pnp-id.pub 2>"$T/err" && grep -q "not trusted" "$T/err" &&
       [[ -z $(ls "$RD/b/state/pnp/identities" 2>/dev/null) ]]' \
    "--trust: anything but yes trusts nothing"
check '! echo yes | as b --trust "$RD/a/Alice.pnp-id" 2>"$T/err" && grep -q "private identity" "$T/err"' \
    "--trust refuses a private identity"
check 'echo yes | as b --trust Alice.pnp-id.pub 2>"$T/err" && grep -q "$(cat "$RD/a/fp")" "$T/err" &&
       [[ -f "$RD/b/state/pnp/identities/$(tr -d " " <"$RD/a/fp").pnp-id.pub" ]] &&
       [[ $(stat -c %a "$RD/b/state/pnp/identities") == 700 && $(stat -c %a "$RD/b/state/pnp") == 700 ]]' \
    "--trust shows the fingerprint and, after yes, keeps the identity under its fingerprint (folders 700)"
echo yes | as a -q --trust Bob.pnp-id.pub 2>/dev/null
echo yes | as c -q --trust Bob.pnp-id.pub 2>/dev/null

# ---- key bundles
check '! as b -q --remote-format 1 --remote-keygen 1 --identity Bob.pnp-id 2>"$T/err" && grep -q "needs --identity" "$T/err"' \
    "--remote-keygen needs --for (one bundle per correspondent)"
check '! as b -q --remote-format 1 --remote-keygen 1 --identity Bob.pnp-id --for Carol.pnp-id.pub 2>"$T/err" &&
       grep -q "isn.t trusted yet" "$T/err" && [[ -z $(ls "$RD/b" | grep pnp-bundle) ]]' \
    "--remote-keygen refuses to make a bundle for an identity that isn't trusted"
check '! as b -q --remote-format 1 --remote-keygen 1 --identity Bob.pnp-id.pub --for Alice.pnp-id.pub 2>"$T/err" &&
       grep -q "needs your private one" "$T/err"' \
    "--remote-keygen needs the owner's private identity"
check 'as b -q --remote-format 1 --remote-keygen 2 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>"$T/err" &&
       BA=$(ls "$RD/b"/Bob-for-Alice-*.pnp-bundle) && [[ -f $BA.key ]] &&
       [[ $(head -c 8 "$BA") == PNPRB001 && $(head -c 8 "$BA.key") == PNPRS001 && $(stat -c %a "$BA.key") == 600 ]] &&
       [[ $(size_of "$BA") == $((200 + 2 * SET + SIG)) && $(size_of "$BA.key") == $((64 + 2 + 2 * SLOT)) ]]' \
    "--remote-keygen 2: a public bundle (header, 2 key sets, signature) and a private one (600: header, 2 state bytes, 2 slots)"
BA=$(ls "$RD/b"/Bob-for-Alice-*.pnp-bundle)
cp "$BA" "$RD/a/" && cp "$BA" "$RD/c/"
BAN=$(basename "$BA")
check 'as b --bundle-info "$BA.key" | grep -q "keys: 2, used and destroyed: 0, left: 2" &&
       as a --bundle-info "$BAN" >"$T/out" && grep -q "owner: Bob" "$T/out" && grep -q "keys: 2, used by you: 0" "$T/out" &&
       grep -q "expires: $(date -u -d "+365 days" +%Y-%m-%d)" "$T/out"' \
    "--bundle-info shows both sides' view; a bundle expires after a year by default"

# ---- remote packages
head -c 300000 /dev/urandom >"$RD/a/msg"
check '! as a -q --to "$BAN" msg 2>"$T/err" && grep -q "needs --identity" "$T/err" && [[ ! -e "$RD/a/msg.pnp" ]]' \
    "--to needs the sender's identity: every package is signed"
check '! as c -q --to "$BAN" --identity Carol.pnp-id msg 2>"$T/err" && grep -q "made for someone else" "$T/err"' \
    "--to refuses a bundle made for someone else (each correspondent has their own)"
check 'as a -q --to "$BAN" --identity Alice.pnp-id msg 2>"$T/err" &&
       grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/err" && grep -q "meet first" "$T/err" &&
       [[ $(head -c 8 "$RD/a/msg.pnp") == PNPRC001 && $(size_of "$RD/a/msg.pnp") == $((PKG_HDR + (1 << 20) + SIG)) ]]' \
    "--to: a remote package (PNPRC001: header, a 1 MiB container, signature), with the warning even under -q"
check 'as a --bundle-info "$BAN" | grep -q "used by you: 1, left: 1"' "the sender records the key as used"
cp "$RD/a/msg.pnp" "$RD/b/" && cp "$RD/a/msg.pnp" "$RD/b/msg2.pnp"
check 'as b -q --verify msg.pnp 2>"$T/err" && grep -q "WARNING" "$T/err" && [[ ! -e "$RD/b/msg" ]] &&
       as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "--verify on a remote package checks it, writes nothing and keeps the key"
cp "$RD/b/msg.pnp" "$RD/b/bad.pnp"
printf '\x01' | dd of="$RD/b/bad.pnp" bs=1 seek=$((PKG_HDR + 5000)) conv=notrunc 2>/dev/null
check '! as b -q -d bad.pnp 2>"$T/err" && grep -q "isn.t signed by" "$T/err" && [[ ! -e "$RD/b/bad" ]] &&
       as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "a changed byte in a package fails the signature check: nothing written, the key kept"
check 'as b -q -d msg.pnp 2>"$T/err" && cmp -s "$RD/b/msg" "$RD/a/msg" && grep -q "WARNING" "$T/err" &&
       as b --bundle-info "$BA.key" | grep -q "used and destroyed: 1, left: 1"' \
    "-d decrypts the package (signature checked), with the warning, and destroys its key"
slot0=$((64 + 2))
check '[[ $(od -An -v -tx1 -j $slot0 -N $SLOT "$BA.key" | tr -d " \n" | tr -d 0) == "" ]] &&
       [[ $(od -An -tx1 -j 64 -N 1 "$BA.key" | tr -d " ") == 01 ]]' \
    "the used key's slot is overwritten with zeros in place and its state byte set"
check '! as b -q -d -o again msg2.pnp 2>"$T/err" && grep -q "already used and destroyed" "$T/err" && [[ ! -e "$RD/b/again" ]]' \
    "a second package for the same key (a copy) is refused: each key opens one package"

# ---- the sandbox: once the files are open, a remote command can't touch anything outside their folders
PNP_TEST_PROBE=/etc/hostname as b -q --verify msg2.pnp 2>"$T/probe"
if [[ -z "${PNP_SANITIZE:-}" ]] && grep -q "Permission denied" "$T/probe"; then
    check 'grep -q "probe read /etc/hostname: Permission denied" "$T/probe" && grep -q "probe create: Permission denied" "$T/probe"' \
        "a remote decrypt is fenced in (Landlock): nothing outside its folders can be read or made"
else
    echo "SKIP remote fence check (no Landlock in this kernel, or a sanitizer build)"
fi

# ---- running out, expiry, size
check 'as a -q --to "$BAN" --identity Alice.pnp-id -o m2.pnp --size 2M msg 2>/dev/null &&
       [[ $(size_of "$RD/a/m2.pnp") == $((PKG_HDR + (2 << 20) + SIG)) ]]' \
    "--size sets the container's size"
check '! as a -q --to "$BAN" --identity Alice.pnp-id -o m3.pnp msg 2>"$T/err" && grep -q "every key of this bundle has been used" "$T/err" &&
       [[ ! -e "$RD/a/m3.pnp" ]]' \
    "a used-up bundle is refused: ask for a new one"
cp "$RD/a/m2.pnp" "$RD/b/"
check 'as b -q -d m2.pnp 2>/dev/null && cmp -s "$RD/b/m2" "$RD/a/msg"' "the --size package decrypts"
check 'as b -q --remote-format 1 --remote-keygen 1 --expires 10 --identity Bob.pnp-id --for Alice.pnp-id.pub -o "$RD/b" 2>/dev/null' \
    "--expires DAYS"
B10=$(ls -t "$RD/b"/Bob-for-Alice-*.pnp-bundle | head -1)
cp "$B10" "$RD/a/"
check '! PNP_TEST_NOW=$(date -u -d "+11 days" +%Y-%m-%d) as a -q --to "$(basename "$B10")" --identity Alice.pnp-id -o m4.pnp msg 2>"$T/err" &&
       grep -q "expired on $(date -u -d "+10 days" +%Y-%m-%d)" "$T/err" && [[ ! -e "$RD/a/m4.pnp" ]]' \
    "an expired bundle is refused"
check 'as b -q --remote-format 1 --remote-keygen 1 --indefinite --identity Bob.pnp-id --for Alice.pnp-id.pub 2>/dev/null &&
       as b --bundle-info "$(ls -t "$RD/b"/Bob-for-Alice-*.pnp-bundle.key | head -1)" | grep -q "expires: never"' \
    "--indefinite: a bundle with no expiry date"
check '! as b -q --remote-format 1 --remote-keygen 1 --indefinite --expires 5 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>/dev/null' \
    "--expires and --indefinite don't go together"

# ---- a damaged bundle, an untrusted owner
cp "$B10" "$RD/a/damaged.pnp-bundle"
printf '\x01' | dd of="$RD/a/damaged.pnp-bundle" bs=1 seek=1000 conv=notrunc 2>/dev/null
check '! as a -q --to damaged.pnp-bundle --identity Alice.pnp-id -o m5.pnp msg 2>"$T/err" && grep -q "signature doesn.t match" "$T/err"' \
    "a bundle changed in transit is refused (its owner's signature)"
mv "$RD/a/state/pnp/identities" "$RD/a/ids-aside"
check '! as a -q --to "$(basename "$B10")" --identity Alice.pnp-id -o m5.pnp msg 2>"$T/err" && grep -q "isn.t trusted yet" "$T/err"' \
    "a bundle whose owner isn't trusted is refused"
rm -rf "$RD/a/state/pnp/identities" && mv "$RD/a/ids-aside" "$RD/a/state/pnp/identities" # pnp made an empty one meanwhile

# ---- passphrases on the private identity and the private bundle
echo "correct horse battery staple remote" >"$RD/pass"
echo "wrong" >"$RD/wrong"
check 'as a -q --remote-format 1 --remote-identity Alice2 --protect --kdf-memory 8 --passphrase-file "$RD/pass" >/dev/null 2>&1 &&
       [[ $(head -c 8 "$RD/a/Alice2.pnp-id") == PNPIP001 ]] &&
       ! as a --fingerprint Alice2.pnp-id 2>/dev/null && as a --fingerprint Alice2.pnp-id.pub >/dev/null' \
    "--remote-identity --protect: a locked private identity (PNPIP001)"
cp "$RD/a/Alice2.pnp-id.pub" "$RD/b/" && echo yes | as b -q --trust Alice2.pnp-id.pub 2>/dev/null
check 'as b -q --remote-format 1 --remote-keygen 1 --identity Bob.pnp-id --for Alice2.pnp-id.pub --protect --kdf-memory 8 --passphrase-file "$RD/pass" 2>/dev/null &&
       BP=$(ls "$RD/b"/Bob-for-Alice2-*.pnp-bundle) && [[ $(head -c 8 "$BP.key") == PNPRP001 ]] &&
       [[ $(size_of "$BP.key") == $((64 + 52 + 1 + SLOT)) ]]' \
    "--remote-keygen --protect: a locked private bundle (PNPRP001, with the protection block)"
BP=$(ls "$RD/b"/Bob-for-Alice2-*.pnp-bundle)
cp "$BP" "$RD/a/"
check '! as a -q --to "$(basename "$BP")" --identity Alice2.pnp-id --passphrase-file "$RD/wrong" -o p.pnp msg 2>"$T/err" &&
       grep -q "wrong passphrase" "$T/err" &&
       as a -q --to "$(basename "$BP")" --identity Alice2.pnp-id --passphrase-file "$RD/pass" -o p.pnp msg 2>/dev/null' \
    "a locked private identity signs only with its passphrase"
cp "$RD/a/p.pnp" "$RD/b/"
check '! as b -q -d --passphrase-file "$RD/wrong" p.pnp 2>"$T/err" && grep -q "wrong passphrase" "$T/err" && [[ ! -e "$RD/b/p" ]] &&
       as b -q -d --passphrase-file "$RD/pass" p.pnp 2>/dev/null && cmp -s "$RD/b/p" "$RD/a/msg" &&
       [[ $(od -An -tx1 -j $((64 + 52)) -N 1 "$BP.key" | tr -d " ") == 01 ]]' \
    "a locked private bundle decrypts only with its passphrase, and its slot is destroyed after"

# ---- several files in one package (PNPRC002): names inside, decrypted into a new folder
as b -q --remote-format 1 --remote-keygen 3 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>/dev/null
BM=$(ls -t "$RD/b"/Bob-for-Alice-*.pnp-bundle | head -1)
cp "$BM" "$RD/a/" && BMN=$(basename "$BM")
mkdir -p "$RD/a/x" "$RD/a/y" && echo one >"$RD/a/one.txt" && : >"$RD/a/empty" && head -c 300000 /dev/urandom >"$RD/a/big.bin"
echo x >"$RD/a/x/same" && echo y >"$RD/a/y/same"
check '! as a -q --to "$BMN" --identity Alice.pnp-id x/same y/same 2>"$T/err" && grep -q "two files are named same" "$T/err" &&
       [[ ! -e "$RD/a/x/same+1.pnp" ]] && as a --bundle-info "$BMN" | grep -q "used by you: 0"' \
    "--to with two files of the same name is refused before a key is taken"
check 'as a -q --to "$BMN" --identity Alice.pnp-id one.txt empty big.bin 2>/dev/null &&
       [[ $(head -c 8 "$RD/a/one.txt+2.pnp") == PNPRC002 && $(size_of "$RD/a/one.txt+2.pnp") == $((PKG_HDR + (1 << 20) + SIG)) ]] &&
       ! grep -q "big.bin" "$RD/a/one.txt+2.pnp"' \
    "--to with several files: one PNPRC002 package (FIRST+N.pnp), the names inside encrypted"
cp "$RD/a/one.txt+2.pnp" "$RD/b/"
check 'as b --verify one.txt+2.pnp 2>"$T/err" && grep -q "  empty" "$T/err" && grep -q "  big.bin" "$T/err" && [[ ! -e "$RD/b/one.txt+2" ]]' \
    "--verify on a multi-file package checks it, lists its files and writes nothing"
check 'as b -d one.txt+2.pnp 2>"$T/err" && grep -q "wrote the folder one.txt+2 with 3 files" "$T/err" &&
       cmp -s "$RD/b/one.txt+2/one.txt" "$RD/a/one.txt" && cmp -s "$RD/b/one.txt+2/big.bin" "$RD/a/big.bin" &&
       [[ -f "$RD/b/one.txt+2/empty" && ! -s "$RD/b/one.txt+2/empty" ]] && [[ $(ls -A "$RD/b/one.txt+2" | wc -l) == 3 ]] &&
       [[ $(stat -c %a "$RD/b/one.txt+2") == 700 && $(stat -c %a "$RD/b/one.txt+2/big.bin") == 600 ]] &&
       [[ -z $(ls -A "$RD/b" | grep pnp-part) ]]' \
    "-d on a multi-file package: a new folder (700) with every file (600), an empty one too, and no part folder left"
check 'as a -q --to "$BMN" --identity Alice.pnp-id -o two.pnp one.txt big.bin 2>/dev/null && cp "$RD/a/two.pnp" "$RD/b/" &&
       mkdir "$RD/b/two" && echo mine >"$RD/b/two/keep" && ! as b -q -d two.pnp 2>"$T/err" && grep -q "already exists" "$T/err" &&
       [[ $(ls -A "$RD/b/two") == keep ]] && [[ -z $(ls -A "$RD/b" | grep pnp-part) ]] &&
       as b --bundle-info "$BM.key" | grep -q "used and destroyed: 1"' \
    "a folder already there is refused: nothing written, the part folder removed, the key kept"
check 'as b -q -d -f two.pnp 2>"$T/err" && grep -q "now two.old-1" "$T/err" && [[ $(cat "$RD/b/two.old-1/keep") == mine ]] &&
       cmp -s "$RD/b/two/big.bin" "$RD/a/big.bin"' \
    "-f moves the existing folder aside (FOLDER.old-1), never deleting it"

# ---- drop bundles: anyone who trusts the owner can send, without saying who they are (docs/remote.md)
# Bob publishes a drop bundle; Carol sends anonymously (a new identity), Alice signs with her own and asks for
# replies. Both use the same key (the week's); Bob reads both, and the key stays until its time is over.
check '! as b -q --remote-format 1 --remote-drop 2 2>"$T/err" && grep -q "needs --identity" "$T/err"' "--remote-drop needs the owner's identity"
check 'as b --remote-format 1 --remote-drop 2 --identity Bob.pnp-id 2>"$T/err" && DB=$(ls "$RD/b"/Bob-drop-$(date -u +%Y-%m-%d)-*.pnp-drop) &&
       [[ $(head -c 8 "$DB") == PNPRD001 && $(head -c 8 "$DB.key") == PNPRK001 && $(stat -c %a "$DB.key") == 600 ]] &&
       [[ $(size_of "$DB") == $((200 + 2 * SET + SIG)) && $(size_of "$DB.key") == $((64 + 2 + 2 * SLOT)) ]] &&
       grep -q "no forward secrecy within a key.s lifetime" "$T/err" && grep -qxF "$DB.key" "$RD/b/state/pnp/drops"' \
    "--remote-drop 2: a public drop bundle (PNPRD001) and a private one (PNPRK001, 600), recorded for expiry, with the reuse note"
DB=$(ls "$RD/b"/Bob-drop-*.pnp-drop) && DBN=$(basename "$DB")
cp "$DB" "$RD/a/" && cp "$DB" "$RD/c/"
check 'as c --bundle-info "$DBN" >"$T/out" && grep -q "public drop bundle" "$T/out" && grep -q "owner: Bob" "$T/out" &&
       grep -q "owner.s fingerprint (v1): $(cat "$RD/b/fp")" "$T/out" && grep -q "keys: 2, 7 days each" "$T/out" &&
       grep -q "today: key 1 ($(date -u +%Y-%m-%d) to $(date -u -d "+6 days" +%Y-%m-%d))" "$T/out" &&
       as b --bundle-info "$DB.key" | grep -q "live: 2, destroyed or retired: 0"' \
    "--bundle-info on a drop bundle: owner, fingerprint, keys, today's key; the owner's view counts live keys"
echo "from someone Bob doesn't know" >"$RD/c/tip" && echo "from Alice, who wants an answer" >"$RD/a/tip2"
check 'as c --to "$DBN" tip 2>"$T/err" && grep -q "drop key 1 of 2" "$T/err" && grep -q "signing as anonymous" "$T/err" &&
       [[ $(head -c 8 "$RD/c/tip.pnp") == PNPRA001 && $(size_of "$RD/c/tip.pnp") == $((PKG_HDR + (1 << 20) + SIG)) ]] &&
       [[ $(head -c 8 "$RD/c/tip.pnp.sender.pnp-id") == PNPIS001 && $(stat -c %a "$RD/c/tip.pnp.sender.pnp-id") == 600 ]] &&
       ! grep -qa anonymous "$RD/c/tip.pnp"' \
    "--to a drop bundle without --identity: a drop package (PNPRA001) signed by a new identity, kept beside it (600), its name not in the clear"
check 'as a -q --to "$DBN" --identity Alice.pnp-id --reply 1 tip2 2>/dev/null &&
       [[ $(head -c 8 "$RD/a/tip2.pnp") == PNPRA001 && $(size_of "$RD/a/tip2.pnp") == $((PKG_HDR + (2 << 20) + SIG)) ]] &&
       [[ $(head -c 8 "$RD/a/tip2.pnp.reply.pnp-bundle.key") == PNPRS001 && ! -e "$RD/a/tip2.pnp.reply.pnp-bundle" ]] &&
       [[ ! -e "$RD/a/tip2.pnp.sender.pnp-id" ]] && ! grep -qa Alice "$RD/a/tip2.pnp"' \
    "--to a drop bundle with --identity and --reply 1: the reply bundle inside (its private half kept), Alice's name not in the clear"
check '! as c -q --to "$BAN" --identity Carol.pnp-id --reply 1 tip 2>"$T/err" && grep -q "goes with a drop bundle or a v2 bundle" "$T/err" &&
       ! as c -q --to "$DBN" --identity Carol.pnp-id --forget-identity tip 2>"$T/err" && grep -q "forget-identity is for" "$T/err"' \
    "--reply is for drop bundles (in v1), and --forget-identity for a new identity"
check 'as c -q --to "$DBN" --forget-identity -o tip3.pnp tip 2>/dev/null && [[ -f "$RD/c/tip3.pnp" && ! -e "$RD/c/tip3.pnp.sender.pnp-id" ]]' \
    "--forget-identity: the new identity isn't kept"
cp "$RD/c/tip.pnp" "$RD/a/tip2.pnp" "$RD/b/"
check 'as b --verify tip.pnp 2>"$T/err" && grep -q "checks out" "$T/err" && [[ ! -e "$RD/b/tip" && ! -e "$RD/b/tip.from.pnp-id.pub" ]]' \
    "--verify on a drop package checks it and writes nothing"
check 'as b -d tip.pnp 2>"$T/err" && cmp -s "$RD/b/tip" "$RD/c/tip" &&
       grep -q "signed by an identity you don.t trust, named \"anonymous\"" "$T/err" &&
       grep -q "$(as c --fingerprint tip.pnp.sender.pnp-id | head -1 | sed "s/.*: //")" "$T/err" &&
       [[ $(as b --fingerprint tip.from.pnp-id.pub | head -1 | sed "s/.*: //") == $(as c --fingerprint tip.pnp.sender.pnp-id | head -1 | sed "s/.*: //") ]] &&
       as b --bundle-info "$DB.key" | grep -q "live: 2"' \
    "-d on a drop package: decrypted, the signer shown as an untrusted identity with its fingerprint, its public identity written; the key stays"
check 'as b -d tip2.pnp 2>"$T/err" && cmp -s "$RD/b/tip2" "$RD/a/tip2" && grep -q "signed by Alice, a trusted identity" "$T/err" &&
       [[ $(head -c 8 "$RD/b/tip2.reply.pnp-bundle") == PNPRB001 ]] && as b --bundle-info tip2.reply.pnp-bundle | grep -q "owner: Alice"' \
    "a second sender, the same drop key: decrypted too; a trusted signer is named, and the reply bundle written"
echo "Thanks, Alice" >"$RD/b/answer"
check 'as b -q --to tip2.reply.pnp-bundle --identity Bob.pnp-id answer 2>/dev/null && cp "$RD/b/answer.pnp" "$RD/a/" &&
       as a -q -d -k tip2.pnp.reply.pnp-bundle.key answer.pnp 2>/dev/null && cmp -s "$RD/a/answer" "$RD/b/answer"' \
    "the reply bundle works: Bob answers, Alice reads it with the private half she kept"
cp "$RD/b/tip.pnp" "$RD/b/badtip.pnp"
flip_byte "$RD/b/badtip.pnp" $((PKG_HDR + 3000))
check '! as b -q -d badtip.pnp 2>"$T/err" && grep -q "integrity check failed" "$T/err" && [[ ! -e "$RD/b/badtip" ]] &&
       [[ ! -e "$RD/b/badtip.from.pnp-id.pub" ]]' \
    "a changed byte in a drop package fails the integrity check: nothing written"
check 'PNP_TEST_WRONG_SIGNER=1 as c -q --forget-identity --to "$DBN" -o forged.pnp tip 2>/dev/null && cp "$RD/c/forged.pnp" "$RD/b/" &&
       ! as b -q -d forged.pnp 2>"$T/err" && grep -q "signature inside doesn.t match the identity inside" "$T/err" &&
       [[ ! -e "$RD/b/forged" && ! -e "$RD/b/forged.from.pnp-id.pub" ]]' \
    "a drop package whose signature doesn't match the identity inside is refused: nothing written"
check 'mkdir -p "$RD/b/other" && ! as b -q -d -o other/x -k "$BA.key" tip.pnp 2>"$T/err" && grep -q "no private drop bundle" "$T/err"' \
    "a drop package doesn't open with a paired bundle's key"
# the days: today's key, the next week's, after the last; a key destroyed when its time is over (days + grace)
check 'PNP_TEST_NOW=$(date -u -d "+7 days" +%Y-%m-%d) as c --to "$DBN" -o wk2.pnp tip 2>"$T/err" &&
       grep -q "drop key 2 of 2" "$T/err" && cp "$RD/c/wk2.pnp" "$RD/b/"' "a week later, senders use the drop bundle's second key"
check '! PNP_TEST_NOW=$(date -u -d "+14 days" +%Y-%m-%d) as c -q --to "$DBN" -o late.pnp tip 2>"$T/err" &&
       grep -q "last key ended on $(date -u -d "+13 days" +%Y-%m-%d)" "$T/err" && [[ ! -e "$RD/c/late.pnp" ]]' \
    "after the last key's days, the drop bundle is refused"
check 'as b -q --remote-format 1 --remote-drop 1 --identity Bob.pnp-id --start $(date -u -d "+30 days" +%Y-%m-%d) -o "$RD/b" 2>/dev/null &&
       DF=$(ls -t "$RD/b"/Bob-drop-*.pnp-drop | head -1) && cp "$DF" "$RD/c/" &&
       ! as c -q --to "$(basename "$DF")" -o early.pnp tip 2>"$T/err" && grep -q "can.t be used yet" "$T/err"' \
    "--start: a drop bundle can't be used before its first key's day"
check '! as b -q --remote-format 1 --remote-drop 2 --identity Bob.pnp-id --start $(date -u -d "-40 days" +%Y-%m-%d) 2>"$T/err" &&
       grep -q "every key.s time would already be over" "$T/err"' \
    "--start so far back that every key's time is over is refused (before any key is made)"
check 'PNP_TEST_NOW=$(date -u -d "+13 days" +%Y-%m-%d) as b --bundle-info "$DB.key" 2>"$T/err" | grep -q "live: 2" &&
       PNP_TEST_NOW=$(date -u -d "+14 days" +%Y-%m-%d) as b --bundle-info "$DB.key" 2>"$T/err" >"$T/out" &&
       grep -q "destroyed 1 drop key in $DB.key" "$T/err" && grep -q "live: 1, destroyed or retired: 1" "$T/out" &&
       [[ $(od -An -v -tx1 -j $((64 + 2)) -N $SLOT "$DB.key" | tr -d " \n" | tr -d 0) == "" ]]' \
    "a drop key is destroyed at the first run after its days + 7 days of grace (its slot zeroed), not before"
check '! PNP_TEST_NOW=$(date -u -d "+14 days" +%Y-%m-%d) as b -q -d -o again tip.pnp 2>"$T/err" &&
       grep -q "time is over.*it was destroyed, and the package can.t be read" "$T/err" && [[ ! -e "$RD/b/again" ]]' \
    "a package for a destroyed drop key can't be read"
check 'as b -q -d -o wk2out wk2.pnp 2>/dev/null && cmp -s "$RD/b/wk2out" "$RD/c/tip" &&
       as b --retire-drop "$DB.key" --keys 2 2>"$T/err" && grep -q "destroyed 1 drop key (2 to 2)" "$T/err" &&
       grep -qF -- "--drop-notice $DB --identity" "$T/err" &&
       ! as b -q -d -o wk2again wk2.pnp 2>"$T/err" && grep -q "retired or destroyed" "$T/err"' \
    "--retire-drop --keys 2 destroys a live key early: its packages can't be read any more"
check '! as b -q --retire-drop "$BA.key" 2>"$T/err" && grep -q "isn.t a private drop bundle" "$T/err"' \
    "--retire-drop refuses a paired bundle's private half"

# ---- signatures: a file (detached .pnp-rsig), a message in text (to paste anywhere); identities as text
RSIG=29942 # the signature block: 150-byte header + SLH-DSA signature
head -c 70000 /dev/urandom >"$RD/a/doc"
check 'as a -q --remote-format 1 --remote-sign doc --identity Alice.pnp-id 2>"$T/err" && grep -q "COMPUTATIONAL SECURITY only" "$T/err" &&
       [[ $(head -c 8 "$RD/a/doc.pnp-rsig") == PNPRG001 && $(size_of "$RD/a/doc.pnp-rsig") == $RSIG ]] &&
       [[ $(stat -c %a "$RD/a/doc.pnp-rsig") == 644 ]]' \
    "--remote-sign FILE: a detached signature (PNPRG001, 29942 bytes), with its computational note even under -q"
cp "$RD/a/doc" "$RD/a/doc.pnp-rsig" "$RD/b/" && cp "$RD/a/doc" "$RD/a/doc.pnp-rsig" "$RD/c/"
check 'as b --remote-verify doc.pnp-rsig 2>"$T/err" && grep -q "good signature on doc from Alice" "$T/err" &&
       grep -q "$(cat "$RD/a/fp")" "$T/err"' \
    "--remote-verify: a good signature from a trusted identity, with its fingerprint"
check '! as c --remote-verify doc.pnp-rsig 2>"$T/err" && grep -q "isn.t one you trust" "$T/err" && grep -q "$(cat "$RD/a/fp")" "$T/err"' \
    "--remote-verify refuses a valid signature from an identity that isn't trusted (anyone can pick any name)"
cp "$RD/b/doc" "$RD/b/doc2" && printf '\x01' | dd of="$RD/b/doc2" bs=1 seek=1234 conv=notrunc 2>/dev/null
check '! as b -q --remote-verify doc.pnp-rsig doc2 2>"$T/err" && grep -q "doesn.t match doc2" "$T/err"' \
    "a changed byte in the file fails the signature"
check 'printf x >>"$RD/b/doc2" && ! as b -q --remote-verify doc.pnp-rsig doc2 2>"$T/err" && grep -q "isn.t the file that was signed" "$T/err"' \
    "a file of another length isn't the signed file"
cp "$RD/b/doc.pnp-rsig" "$RD/b/bad.pnp-rsig" && cp "$RD/b/doc" "$RD/b/bad"
printf '\x01' | dd of="$RD/b/bad.pnp-rsig" bs=1 seek=20000 conv=notrunc 2>/dev/null
check '! as b -q --remote-verify bad.pnp-rsig 2>"$T/err" && grep -q "doesn.t match" "$T/err"' "a changed byte in the signature fails it"
printf 'Meet at the usual place.\n-----BEGIN PNP SIGNATURE-----\n- a dash line\n  indented  \n\n\n' >"$RD/a/note"
check 'as a -q --remote-format 1 --remote-sign note --text --identity Alice.pnp-id 2>/dev/null && T1="$RD/a/note.pnp-rsig.txt" &&
       [[ $(head -1 "$T1") == "-----BEGIN PNP SIGNED MESSAGE-----" ]] && grep -qx -- "- -----BEGIN PNP SIGNATURE-----" "$T1" &&
       grep -qx "Signer: Alice" "$T1" && grep -qx "Fingerprint: $(cat "$RD/a/fp")" "$T1" && [[ $(tail -1 "$T1") == "-----END PNP SIGNATURE-----" ]]' \
    "--remote-sign --text: the message as text (lines starting with - escaped), signer and fingerprint lines, base64"
cp "$RD/a/note.pnp-rsig.txt" "$RD/b/"
printf 'Meet at the usual place.\n-----BEGIN PNP SIGNATURE-----\n- a dash line\n  indented' >"$T/want"
check 'as b --remote-verify note.pnp-rsig.txt >"$T/out" 2>"$T/err" && cmp -s "$T/out" <(cat "$T/want"; echo) &&
       grep -q "good signature on the message from Alice" "$T/err"' \
    "--remote-verify on a signed message: checks it and prints the message (trailing blanks and empty lines aren't signed)"
check '{ echo "Forwarded:"; sed "s/\$/\r/; s/^Meet.*/& /" "$RD/b/note.pnp-rsig.txt"; echo "-- sent from a phone"; } >"$RD/b/mailed" &&
       as b -q --remote-verify mailed >"$T/out" && cmp -s "$T/out" <(cat "$T/want"; echo)' \
    "a signed message survives CRLF line ends, trailing blanks and text around it (mail, chat)"
check 'sed "s/usual/other/" "$RD/b/note.pnp-rsig.txt" >"$RD/b/m2" && ! as b -q --remote-verify m2 >"$T/out" 2>"$T/err" &&
       grep -q "doesn.t match the message" "$T/err" && [[ ! -s "$T/out" ]]' \
    "a changed word fails the signature, and the message isn't printed"
check 'sed "s/^Signer: Alice/Signer: Bob/" "$RD/b/note.pnp-rsig.txt" >"$RD/b/m3" && ! as b -q --remote-verify m3 2>"$T/err" &&
       grep -q "readable lines" "$T/err"' \
    "the readable signer line must match the signature itself"
check 'sed "2a -unescaped" "$RD/b/note.pnp-rsig.txt" >"$RD/b/m4" && ! as b -q --remote-verify m4 2>"$T/err" && grep -q "escaped" "$T/err" &&
       head -n -1 "$RD/b/note.pnp-rsig.txt" >"$RD/b/m5" && ! as b -q --remote-verify m5 2>"$T/err" && grep -q "ends early" "$T/err"' \
    "an unescaped dash line, or text cut short, is refused as damaged"
check 'printf "from a pipe\n" | as a -q --remote-format 1 --remote-sign - --text --identity Alice.pnp-id >"$T/piped" 2>/dev/null &&
       as b -q --remote-verify - <"$T/piped" >"$T/out" && [[ $(cat "$T/out") == "from a pipe" ]]' \
    "--remote-sign - --text reads standard input and writes standard output; --remote-verify - reads a paste"
check 'sed -n "/^\$/,/^-----END/p" "$RD/b/note.pnp-rsig.txt" | grep -v -- "-----END" | base64 -d >"$RD/b/doc.pnp-rsig" 2>/dev/null &&
       ! as b -q --remote-verify doc.pnp-rsig 2>"$T/err" && grep -q "message.s signature, not a file.s" "$T/err"' \
    "a message's signature block can't pass as a file's signature (the kind is signed)"
check '! printf "" | as a -q --remote-format 1 --remote-sign - --text --identity Alice.pnp-id 2>"$T/err" && grep -q "empty" "$T/err" &&
       ! as a -q --remote-format 1 --remote-sign note --text --identity Alice.pnp-id.pub 2>"$T/err" && grep -q "needs your private one" "$T/err"' \
    "--remote-sign refuses an empty message and a public identity"
check 'as a --export-identity Alice.pnp-id.pub >"$RD/a/alice.txt" 2>/dev/null &&
       [[ $(head -1 "$RD/a/alice.txt") == "-----BEGIN PNP PUBLIC IDENTITY-----" ]] && grep -qx "Name: Alice" "$RD/a/alice.txt" &&
       grep -qx "Fingerprint: $(cat "$RD/a/fp")" "$RD/a/alice.txt" && [[ $(wc -c <"$RD/a/alice.txt") -lt 600 ]] &&
       [[ $(as a --fingerprint alice.txt | head -1) == "identity Alice (v1 fingerprint): $(cat "$RD/a/fp")" ]] &&
       cmp -s "$RD/a/alice.txt" <(as a --export-identity Alice.pnp-id 2>/dev/null)' \
    "--export-identity: a public identity as a few lines of text (the same from the private one); --fingerprint reads it"
cp "$RD/a/alice.txt" "$RD/c/"
check 'sed "s/^Name: Alice/Name: Bob/" "$RD/c/alice.txt" >"$RD/c/fake.txt" && ! echo yes | as c --trust fake.txt 2>"$T/err" &&
       grep -q "readable lines" "$T/err"' \
    "an identity's text with a changed name line is refused"
check '{ cat "$RD/c/alice.txt"; echo yes; } | as c --trust - 2>"$T/err" && grep -q "Fingerprint: $(cat "$RD/a/fp")" "$T/err" &&
       as c -q --remote-verify doc.pnp-rsig' \
    "--trust - takes a pasted identity, then the typed yes; the signature then checks out"
PNP_TEST_PROBE=/etc/hostname as b -q --remote-verify note.pnp-rsig.txt >/dev/null 2>"$T/probe"
if [[ -z "${PNP_SANITIZE:-}" ]] && grep -q "Permission denied" "$T/probe"; then
    check 'grep -q "probe read /etc/hostname: Permission denied" "$T/probe"' \
        "a signature check is fenced in (Landlock): nothing outside its folders can be read"
else
    echo "SKIP remote-verify fence check (no Landlock in this kernel, or a sanitizer build)"
fi

# ---- the interactive mode (parity with the command line): R for the remote screen, Enter on remote files
rtui() { # $1: folder, $2: whose state, $3: keys (printf format); the screen goes to $T/tui.out
    # timeout: a guard, not a timing assumption. script(1) passes the end of input on only once (a Ctrl-D), so keys
    # out of step with the screens would otherwise leave pnp waiting forever instead of failing the check
    (cd "$1" && printf "$3" | TERM=xterm XDG_STATE_HOME="$2" PNP_TEST_MEDIA="$RD/media" timeout 120 script -qec "$PNP" \
        "$T/tui.out" >/dev/null 2>&1)
}
mkdir -p "$RD/d" "$RD/media" "$RD/bt"
DS="$RD/dstate"
rtui "$RD/d" "$DS" 'Rj\rDana\r\r\nqq' # R, Make my identity, name, no passphrase, Enter after, back, quit
check '[[ $(head -c 8 "$RD/d/Dana.pnp-id") == PNPIS002 && -f "$RD/d/Dana.pnp-id.pub" ]] && grep -q "PNP Remote" "$T/tui.out"' \
    "interactive: R, Make my identity makes the private and public identity (v2)"
cp "$RD/b/Bob.pnp-id.pub" "$RD/d/"
rtui "$RD/d" "$DS" 'Rjj\r\r\r\ryes\n\nqq' # Trust..., from a file, compare by eye, the first .pnp-id.pub (Bob's), type yes
check '[[ -f "$DS/pnp/identities/$(tr -d " " <"$RD/b/fp").pnp-id.pub" ]] && grep -q "Fingerprint: $(cat "$RD/b/fp")" "$T/tui.out"' \
    "interactive: Trust shows the fingerprint and trusts the identity after yes"
cp "$RD/d/Dana.pnp-id.pub" "$RD/b/" && echo yes | as b -q --trust Dana.pnp-id.pub 2>/dev/null
as b -q --remote-format 1 --remote-keygen 1 --identity Bob.pnp-id --for Dana.pnp-id.pub 2>/dev/null
BD=$(ls "$RD/b"/Bob-for-Dana-*.pnp-bundle)
cp "$BD" "$RD/d/" && echo "sent from the interactive mode" >"$RD/d/note.txt"
rtui "$RD/d" "$DS" 'GR\r\r\r\r\rqq' # note.txt, R, Send, the bundle, the identity, automatic size, Enter on the warning
check 'grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/tui.out" && grep -q "meet first" "$T/tui.out" &&
       grep -q "No, go back" "$T/tui.out" && [[ ! -e "$RD/d/note.txt.pnp" ]]' \
    "interactive: sending shows the flashing warning screen, and Enter on its default (No, go back) sends nothing"
rtui "$RD/d" "$DS" 'GR\r\r\r\rj\r\nqq' # the same, then down to "I understand, continue"
check '[[ $(head -c 8 "$RD/d/note.txt.pnp") == PNPRC001 ]]' \
    "interactive: choosing I understand, continue sends the file as a remote package"
cp "$RD/d/note.txt.pnp" "$RD/bt/" && cp "$BD.key" "$RD/bt/"
rtui "$RD/bt" "$RD/b/state" 'G\r\r\nq' # note.txt.pnp, Enter, Enter on the warning's default: nothing
check '[[ ! -e "$RD/bt/note.txt" ]] && grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/tui.out"' \
    "interactive: Enter on a remote package shows the warning first; going back decrypts nothing"
rtui "$RD/bt" "$RD/b/state" 'G\rj\r\nq'
check 'cmp -s "$RD/bt/note.txt" "$RD/d/note.txt" && grep -q "key 1 destroyed" "$T/tui.out"' \
    "interactive: continuing decrypts it with the private bundle found in the folder, and destroys the key"
rtui "$RD/bt" "$RD/b/state" 'j\r\nq' # the private bundle: Enter shows its details
check 'grep -q "used and destroyed: 1" "$T/tui.out"' "interactive: Enter on a key bundle shows its details"

# interactive signatures: write a message and sign it, copy (OSC 52) and save; share the identity as text; paste a
# signed message to check it, or an identity to trust it; sign a file; Enter on a signature checks it
rtui "$RD/d" "$DS" 'Rjjjjj\rHello from Dana\rsecond line\033\r\rcw\rqqq' # Esc, Sign it, the identity, c, w, Enter
check '[[ $(head -1 "$RD/d/message.pnp-rsig.txt") == "-----BEGIN PNP SIGNED MESSAGE-----" ]] &&
       as b --remote-verify "$RD/d/message.pnp-rsig.txt" >"$T/out" 2>/dev/null && [[ $(cat "$T/out") == "Hello from Dana"$'"'"'\n'"'"'"second line" ]]' \
    "interactive: Write a message and sign it, then w saves the signed message, which checks out on the command line"
check 'grep -qF "$(printf "\033]52;c;%s\a" "$(base64 -w0 "$RD/d/message.pnp-rsig.txt")")" "$T/tui.out"' \
    "interactive: c hands the signed message to the terminal's clipboard (OSC 52)"
rtui "$RD/d" "$DS" 'Rjjjjjjj\rj\rw\rqqq' # Share my public identity, the second .pub (Dana's), w, Enter
check 'cmp -s "$RD/d/Dana.pnp-id.txt" <(as d --export-identity Dana.pnp-id.pub 2>/dev/null)' \
    "interactive: Share my public identity as text saves the same text as --export-identity"
rtui_paste() { # $1: folder, $2: whose state, $3: keys before (printf format), $4: a file to paste, $5: keys after
    # The paste is held back until the paste screen is up (a condition, polled): written before pnp puts the
    # terminal in raw mode, it would go through the kernel's line editing, whose 4 KB buffer drops most of a 40 KB
    # signed message. A real paste arrives on the paste screen, in raw mode. It goes in 1 KB pieces, each sent once
    # the screen's byte count shows the one before arrived: script(1) from util-linux 2.37 (ubuntu 22.04) drops what
    # it can't write to the terminal at once, so the whole 40 KB in one go lost most of it there.
    rm -f "$T/tui.out" "$T/keys.fifo" && mkfifo "$T/keys.fifo"
    { printf "$3"
      for _ in $(seq 600); do grep -q "Paste the whole text" "$T/tui.out" 2>/dev/null && break; sleep 0.05; done
      # The count is drawn right after a style escape ("\033[2m1024 bytes"), so it's matched after any non-digit.
      # If a count never shows up, the rest isn't sent: the check then fails within pnp's timeout, not after one
      # wait per piece.
      local size sent=0 got
      size=$(stat -c %s "$4")
      while (( sent < size )); do
          tail -c +$((sent + 1)) "$4" | head -c 1024
          sent=$(( sent + 1024 < size ? sent + 1024 : size )) got=
          for _ in $(seq 600); do grep -aqE "(^|[^0-9])$sent bytes" "$T/tui.out" 2>/dev/null && got=1 && break; sleep 0.05; done
          [[ $got ]] || break
      done
      printf "$5"; } >"$T/keys.fifo" &
    (cd "$1" && TERM=xterm XDG_STATE_HOME="$2" PNP_TEST_MEDIA="$RD/media" timeout 120 script -fqec "$PNP" \
        "$T/tui.out" <"$T/keys.fifo" >/dev/null 2>&1)
    wait
}
cp "$RD/d/message.pnp-rsig.txt" "$RD/bt/"
rtui_paste "$RD/bt" "$RD/b/state" 'Rjjjjjj\r' "$RD/d/message.pnp-rsig.txt" '\033\r\nqq' # paste, Esc, Check it, Enter
check 'grep -q "good signature on the message from Dana" "$T/tui.out" && grep -q "Hello from Dana" "$T/tui.out"' \
    "interactive: Check a signed message takes a paste, checks it and shows the message"
sed s/second/SECOND/ "$RD/d/message.pnp-rsig.txt" >"$RD/changed.txt" # the same length: the signature catches it
rtui_paste "$RD/bt" "$RD/b/state" 'Rjjjjjj\r' "$RD/changed.txt" '\033\r\nqq'
check 'grep -q "doesn.t match the message" "$T/tui.out" && ! grep -q "good signature" "$T/tui.out"' \
    "interactive: a changed pasted message fails the check"
mkdir -p "$RD/e"
rtui_paste "$RD/e" "$RD/e/state" 'Rjj\rj\r\r' "$RD/d/Dana.pnp-id.txt" '\033\ryes\n\nqq' # Trust, Paste, by eye, Esc, Check it, yes
check '[[ -f "$RD/e/state/pnp/identities/$(as d --fingerprint Dana.pnp-id.pub | head -1 | sed "s/.*: //; s/ //g").pnp-id.pub" ]]' \
    "interactive: Trust someone's identity, Paste, takes the identity's text and trusts it after yes"
mkdir -p "$RD/s" && cp "$RD/d/Dana.pnp-id" "$RD/s/" && echo "signed in the interactive mode" >"$RD/s/zz.txt"
rtui "$RD/s" "$DS" 'GRjjjj\r\r\nq' # zz.txt, R, Sign zz.txt, the identity, Enter after
check 'cp "$RD/s/zz.txt" "$RD/s/zz.txt.pnp-rsig" "$RD/bt/" && as b -q --remote-verify "$RD/bt/zz.txt.pnp-rsig"' \
    "interactive: Sign FILE writes a detached signature that checks out on the command line"
rtui "$RD/bt" "$RD/b/state" 'G\r\nq' # the last entry, zz.txt.pnp-rsig
check 'grep -q "good signature on zz.txt from Dana" "$T/tui.out"' "interactive: Enter on a .pnp-rsig checks it"

# interactive: several files selected with Space go in one package
as b -q --remote-format 1 --remote-keygen 1 --identity Bob.pnp-id --for Dana.pnp-id.pub 2>/dev/null
mkdir -p "$RD/m" && cp "$(ls -t "$RD/b"/Bob-for-Dana-*.pnp-bundle | head -1)" "$RD/d/Dana.pnp-id" "$RD/m/"
echo first >"$RD/m/f1" && echo second >"$RD/m/f2"
rtui "$RD/m" "$DS" 'G k R\r\r\r\rj\r\nq' # f2 selected, up, f1 selected, R, Send, bundle, identity, size, continue
check '[[ $(head -c 8 "$RD/m/f1+1.pnp") == PNPRC002 ]] && cp "$RD/m/f1+1.pnp" "$RD/b/" && as b -q -d f1+1.pnp 2>/dev/null &&
       cmp -s "$RD/b/f1+1/f1" "$RD/m/f1" && cmp -s "$RD/b/f1+1/f2" "$RD/m/f2"' \
    "interactive: files selected with Space, then R, Send: one package holding them all"

# interactive drop bundles: make one (R, Make a drop bundle), send with it as a new identity, read it (Enter),
# retire its keys (R, Retire drop keys)
mkdir -p "$RD/dd" "$RD/src" && cp "$RD/d/Dana.pnp-id" "$RD/dd/"
# (Backspace as Ctrl-H: keys typed ahead pass the kernel's line editing first, where DEL is the erase character)
rtui "$RD/dd" "$DS" 'Rjjjjjjjj\r\r\010\0101\r\r\r\r\r\nqq' # R, Make a drop bundle, identity, 1 key, defaults, no lock
DD=$(ls "$RD/dd"/Dana-drop-*.pnp-drop 2>/dev/null)
check '[[ -n "$DD" && $(head -c 8 "$DD") == PNPRD002 && $(head -c 8 "$DD.key") == PNPRK002 ]] && grep -q "Make a drop bundle" "$T/tui.out" &&
       as d --bundle-info "$DD" | grep -q "keys: 1, 7 days each"' \
    "interactive: R, Make a drop bundle makes the public and private drop bundle"
cp "$RD/d/Dana.pnp-id.pub" "$DD" "$RD/src/" && echo yes | XDG_STATE_HOME="$RD/srcstate" "$PNP" -q --trust "$RD/src/Dana.pnp-id.pub" 2>/dev/null
echo "an interactive tip" >"$RD/src/tip.txt"
rtui "$RD/src" "$RD/srcstate" 'GR\r\r\r\r\rj\r\nqq' # tip.txt, R, Send, the drop bundle, new identity kept, no reply, size, continue
check '[[ $(head -c 8 "$RD/src/tip.txt.pnp") == PNPRE002 && -f "$RD/src/tip.txt.pnp.sender.pnp-id" ]]' \
    "interactive: Send with a drop bundle, as a new identity kept beside the package"
cp "$RD/src/tip.txt.pnp" "$RD/dd/"
rtui "$RD/dd" "$DS" 'G\rj\r\nq' # tip.txt.pnp, Enter, continue on the warning
check 'cmp -s "$RD/dd/tip.txt" "$RD/src/tip.txt" && grep -q "named \"anonymous\"" "$T/tui.out" && [[ -f "$RD/dd/tip.txt.from.pnp-id.pub" ]]' \
    "interactive: Enter on a drop package decrypts it with the private drop bundle in the folder"
rtui "$RD/dd" "$DS" 'Rjjjjjjjjj\r\r\rj\r\nqq' # R, Retire drop keys, the bundle, every key, yes
check 'as d --bundle-info "$DD.key" | grep -q "live: 0, destroyed or retired: 1"' \
    "interactive: R, Retire drop keys destroys them"
