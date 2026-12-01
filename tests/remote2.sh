# PNP Remote v2 (docs/remote.md "Remote v2", docs/remote-format.md): X25519 beside the three post-quantum KEMs,
# Ed25519 beside SLH-DSA in every signature, the sender sealed inside every package, fingerprints in words, --expect,
# drop notices; and Remote v1, retired, refused with the reason. Sourced by tests/run.sh (tests/remote.sh has the
# rest of PNP Remote's command line and interactive mode), which provides check, $PNP and $T. Alice, Bob and Carol
# have their own state folders; Mallory picks the name "Alice". Key generation (~1.5 s a key
# set) and signing (~5 s) are slow by design, so the bundles are small.

R2="$T/remote2"
rm -rf "$R2" && mkdir -p "$R2"/{a,b,c,m}
as() { local who=$1; shift; (cd "$R2/$who" && XDG_STATE_HOME="$R2/$who/state" "$PNP" "$@"); }
size_of() { stat -c %s "$1"; }
flip_byte() { # $1 file, $2 offset: the byte there inverted (always a change, whatever it was)
    local b; b=$(od -An -tu1 -j "$2" -N 1 "$1" | tr -d " ")
    printf "\\$(printf %03o $((255 - b)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
hexof() { od -An -v -tx1 "$@" | tr -d " \n"; } # a file (or standard input) as one line of hex: keys can hold any byte
SET2=1380944  # a v2 key set: McEliece 1357824 + FrodoKEM 21520 + ML-KEM 1568 + X25519 32
SLOT2=64088   # its slot: 3 public-key hashes (96) + 17704 + 43088 + 3168 + X25519 32
CSIG=29856    # a composite signature: Ed25519 64 + SLH-DSA 29792
ENV=53590     # a v2 package's overhead beside n: clear header 23540 + sealed header 30018 + its two tags (inner, outer) 32
NOW=$(date -u +%Y-%m-%d)

# ---- identities: v2 by default, the fingerprint in hex and in words
check 'as a --remote-identity Alice >"$R2/a/fp2" 2>"$T/err" && as b -q --remote-identity Bob >"$R2/b/fp2" &&
       as c -q --remote-identity Carol >"$R2/c/fp2" && as m -q --remote-identity Alice >"$R2/m/fp2" &&
       for w in a b c m; do head -1 "$R2/$w/fp2" >"$R2/$w/fp"; tail -1 "$R2/$w/fp2" >"$R2/$w/words"; done &&
       [[ $(head -c 8 "$R2/a/Alice.pnp-id") == PNPIS002 && $(head -c 8 "$R2/a/Alice.pnp-id.pub") == PNPIK002 ]] &&
       [[ $(size_of "$R2/a/Alice.pnp-id") == 237 && $(size_of "$R2/a/Alice.pnp-id.pub") == 173 ]] &&
       grep -q "Remote v2 identity" "$T/err" &&
       grep -Eq "^([0-9a-f]{4} ){31}[0-9a-f]{4}$" "$R2/a/fp" && [[ $(wc -w <"$R2/a/words") == 40 ]]' \
    "--remote-identity makes a v2 identity (PNPIS002 237 bytes, PNPIK002 173) by default, its fingerprint in hex and 40 words"
check '[[ $(as a --fingerprint Alice.pnp-id.pub) == "identity Alice (v2 fingerprint): $(cat "$R2/a/fp")"$'"'"'\n'"'"'"in words: $(cat "$R2/a/words")" ]] &&
       [[ $(as a --fingerprint Alice.pnp-id | head -1) == "identity Alice (v2 fingerprint): $(cat "$R2/a/fp")" ]]' \
    "--fingerprint: the v2 fingerprint with its version, and the same 512 bits in words, from either half"
check 'as a --fingerprint --card Alice.pnp-id.pub >"$T/out" && [[ $(sed -n 1p "$T/out") == "PNP Remote identity: Alice" ]] &&
       [[ $(sed -n 2p "$T/out") == "Fingerprint (v2):" ]] && [[ $(sed -n 3,6p "$T/out" | tr -d " \n") == $(tr -d " \n" <"$R2/a/fp") ]] &&
       [[ $(sed -n 3p "$T/out" | wc -w) == 8 ]] &&
       [[ $(sed -n 7p "$T/out") == "In words:" ]] && [[ $(sed -n 8,17p "$T/out" | tr -s " \n" " " | sed "s/^ //; s/ $//") == $(cat "$R2/a/words") ]] &&
       [[ $(sed -n 8p "$T/out" | wc -w) == 4 && $(wc -l <"$T/out") == 17 ]]' \
    "--fingerprint --card: the block an owner publishes (hex eight groups a line, words four to a line)"
check 'as a --export-identity Alice.pnp-id.pub >"$R2/a/alice.txt" 2>/dev/null &&
       grep -qx "Identity: PNP Remote v2, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + Ed25519)" "$R2/a/alice.txt" &&
       grep -qx "Words: $(cat "$R2/a/words")" "$R2/a/alice.txt" && grep -qx "Fingerprint: $(cat "$R2/a/fp")" "$R2/a/alice.txt" &&
       [[ $(as a --fingerprint alice.txt | head -1) == "identity Alice (v2 fingerprint): $(cat "$R2/a/fp")" ]]' \
    "--export-identity v2: the algorithm line, the fingerprint and a Words line; --fingerprint reads the text back"
check 'sed "s/^Words: [a-z]*/Words: zoom/" "$R2/a/alice.txt" >"$R2/b/fake.txt" && ! echo yes | as b --trust fake.txt 2>"$T/err" &&
       grep -q "readable lines" "$T/err"' \
    "an identity's text with a changed Words line is refused"
cp "$R2/a/Alice.pnp-id.pub" "$R2/b/" && cp "$R2/b/Bob.pnp-id.pub" "$R2/a/" && cp "$R2/c/Carol.pnp-id.pub" "$R2/b/"
cp "$R2/m/Alice.pnp-id.pub" "$R2/b/mallory.pnp-id.pub" && cp "$R2/a/Alice.pnp-id.pub" "$R2/c/" && cp "$R2/b/Bob.pnp-id.pub" "$R2/c/"

# ---- --expect: the fingerprint from a second source, compared exactly
check '! echo yes | as b --trust Alice.pnp-id.pub --expect "$(awk "{c = substr(\$0, 1, 1); print (c == \"0\" ? \"1\" : \"0\") substr(\$0, 2)}" "$R2/a/fp")" 2>"$T/err" &&
       grep -q "doesn.t match" "$T/err" && [[ -z $(ls "$R2/b/state/pnp/identities" 2>/dev/null) ]] &&
       ! echo yes | as b --trust Alice.pnp-id.pub --expect "$(cat "$R2/a/fp")" --expect "$(cat "$R2/m/words")" 2>"$T/err" &&
       grep -q "(2 of 2) doesn.t match" "$T/err"' \
    "--expect: one different fingerprint (or one of several) refuses before asking, and trusts nothing"
check '! echo yes | as b --trust Alice.pnp-id.pub --expect "abacus zoom" 2>"$T/err" && grep -q "40 words" "$T/err"' \
    "--expect: something that isn't a fingerprint is refused"
check 'echo yes | as b --trust Alice.pnp-id.pub --expect "$(tr a-z A-Z <"$R2/a/words")" --expect "$(cat "$R2/a/fp")" 2>"$T/err" &&
       grep -q "matches the fingerprints you gave with --expect, exactly" "$T/err" &&
       [[ -f "$R2/b/state/pnp/identities/$(tr -d " " <"$R2/a/fp").pnp-id.pub" ]]' \
    "--expect in words (any case) and in hex: both match, then yes trusts it"
check '! echo no | as b --trust mallory.pnp-id.pub 2>"$T/err" && grep -q "WARNING: this identity is named \"Alice\", like an identity you already trust" "$T/err" &&
       grep -q "the one you trust: $(cat "$R2/a/fp")" "$T/err"' \
    "a second identity named like a trusted one gets a loud warning before the yes"
echo yes | as a -q --trust Bob.pnp-id.pub 2>/dev/null
echo yes | as b -q --trust Carol.pnp-id.pub 2>/dev/null
echo yes | as c -q --trust Alice.pnp-id.pub 2>/dev/null
echo yes | as c -q --trust Bob.pnp-id.pub 2>/dev/null

# ---- bundles
check 'as b -q --remote-keygen 2 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>"$T/err" &&
       BA=$(ls "$R2/b"/Bob-for-Alice-*.pnp-bundle) && [[ $(head -c 8 "$BA") == PNPRB002 && $(head -c 8 "$BA.key") == PNPRS002 ]] &&
       [[ $(size_of "$BA") == $((288 + 2 * SET2 + CSIG)) && $(size_of "$BA.key") == $((96 + 2 + 2 * SLOT2)) ]]' \
    "--remote-keygen: a v2 bundle (PNPRB002: 288-byte header, key sets with X25519, composite signature) and private half"
BA=$(ls "$R2/b"/Bob-for-Alice-*.pnp-bundle) && BAN=$(basename "$BA")
cp "$BA" "$R2/a/"
check 'as a --bundle-info "$BAN" >"$T/out" && grep -q "public key bundle .* (Remote v2)" "$T/out" &&
       grep -q "owner.s fingerprint (v2): $(cat "$R2/b/fp")" "$T/out" && grep -q "in words: $(cat "$R2/b/words")" "$T/out" &&
       as b --bundle-info "$BA.key" | grep -q "(Remote v2)"' \
    "--bundle-info shows the version, and the owner's fingerprint in hex and words"

# ---- packages: one layout, the sender sealed inside
head -c 300000 /dev/urandom >"$R2/a/msg"
check 'as a -q --to "$BAN" --identity Alice.pnp-id msg 2>"$T/err" && [[ $(head -c 8 "$R2/a/msg.pnp") == PNPRE002 ]] &&
       [[ $(size_of "$R2/a/msg.pnp") == $(((1 << 20) + ENV)) ]] && grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/err" &&
       ! grep -qa Alice "$R2/a/msg.pnp" && hexof "$R2/a/msg.pnp" >"$T/pkg.hex" &&
       ! grep -qF "$(tail -c 32 "$R2/a/Alice.pnp-id.pub" | hexof)" "$T/pkg.hex" &&
       ! grep -qF "$(tail -c 96 "$R2/a/Alice.pnp-id.pub" | head -c 64 | hexof)" "$T/pkg.hex"' \
    "--to a v2 bundle: a PNPRE002 package (n + 53590 bytes), the sender's name and keys nowhere in the clear"
cp "$R2/a/msg.pnp" "$R2/b/" && cp "$R2/a/msg.pnp" "$R2/b/copy.pnp" && cp "$R2/a/msg.pnp" "$R2/b/bad.pnp" && cp "$R2/a/msg.pnp" "$R2/b/bad2.pnp"
flip_byte "$R2/b/bad.pnp" $((ENV + 5000))
flip_byte "$R2/b/bad2.pnp" $((23540 + 30000))
check '! as b -q -d bad.pnp 2>"$T/err" && grep -q "integrity check failed" "$T/err" && [[ ! -e "$R2/b/bad" ]] &&
       ! as b -q -d bad2.pnp 2>"$T/err" && [[ ! -e "$R2/b/bad2" ]] && as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "a changed byte in the container or the sealed header is refused before anything is decrypted; the key kept"
SEAL=23540 # the sealed header: kind 0, SLH-DSA key 1, Ed25519 key 65, name length 97, name 98, padding, signature 162
check '(for off in 0 1 66 97 98 150 $((162 + 10)) $((162 + 64 + 500)) 30017 30018 30033 30034 30049; do
           cp "$R2/a/msg.pnp" "$R2/b/sealed.pnp" && flip_byte "$R2/b/sealed.pnp" $((SEAL + off)) &&
           ! as b -q -d sealed.pnp 2>"$T/err.$off" && [[ ! -e "$R2/b/sealed" ]] && cmp -s "$T/err.$off" "$T/err.0" || exit 1
       done) && grep -q "integrity check of its sealed header failed" "$T/err.0" &&
       ! grep -q Alice "$T/err.0" && as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "any change to the sealed header (kind, keys, name length, name, padding, signature) or either layer's tag on it: one error, the key kept"
check 'for at in 32 17 16 1; do cp "$R2/a/msg.pnp" "$R2/b/tag.pnp" && flip_byte "$R2/b/tag.pnp" $(($(size_of "$R2/a/msg.pnp") - at)) &&
           ! as b -q -d tag.pnp 2>"$T/err.t$at" && grep -q "integrity check failed" "$T/err.t$at" && [[ ! -e "$R2/b/tag" ]] || exit 1
       done && as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "either layer's tag on the container (inner: the 32nd to 17th bytes from the end; outer: the last 16) changed: refused, the key kept"
check 'head -c $(($(size_of "$R2/a/msg.pnp") - 16)) "$R2/a/msg.pnp" >"$R2/b/old.pnp" && ! as b -q -d old.pnp 2>"$T/err" &&
       grep -q "made by pnp 0.1.1-alpha.14 or earlier, with one layer" "$T/err" && [[ ! -e "$R2/b/old" ]]' \
    "a package in the one-layer layout of 0.1.1-alpha.14 and earlier (16 bytes shorter) is refused, and named as such"
check 'as b -q --verify msg.pnp 2>/dev/null && [[ ! -e "$R2/b/msg" ]] && as b -q -d msg.pnp 2>"$T/err" && cmp -s "$R2/b/msg" "$R2/a/msg" &&
       as b --bundle-info "$BA.key" | grep -q "used and destroyed: 1"' \
    "-d: checked (tag, then the composite signature, over the encrypted container), decrypted, the key destroyed"
check '! as b -q -d -o again copy.pnp 2>"$T/err" && grep -q "already used and destroyed" "$T/err"' \
    "a copy of the package is refused: the key opened one package"
check 'PNP_TEST_WRONG_SIGNER=1 as a -q --to "$BAN" --identity Alice.pnp-id -o forged.pnp msg 2>/dev/null && cp "$R2/a/forged.pnp" "$R2/b/" &&
       ! as b -q -d forged.pnp 2>"$T/err" && grep -q "isn.t signed by the identity its bundle was made for" "$T/err" &&
       ! grep -q Alice "$T/err" &&
       [[ ! -e "$R2/b/forged" ]] && as b --bundle-info "$BA.key" | grep -q "used and destroyed: 1, left: 1"' \
    "a sealed header naming someone other than the bundle's identity is refused before the container is read (unnamed)"

# ---- --reply on a paired v2 package
cp "$R2/a/msg" "$R2/a/ask"
check 'as b -q --remote-keygen 1 --identity Bob.pnp-id --for Alice.pnp-id.pub -o "$R2/b" 2>/dev/null &&
       B2=$(ls -t "$R2/b"/Bob-for-Alice-*.pnp-bundle | head -1) && cp "$B2" "$R2/a/" &&
       as a -q --to "$(basename "$B2")" --identity Alice.pnp-id --reply 1 ask 2>/dev/null &&
       [[ -f "$R2/a/ask.pnp.reply.pnp-bundle.key" && ! -e "$R2/a/ask.pnp.reply.pnp-bundle" ]] && cp "$R2/a/ask.pnp" "$R2/b/" &&
       as b -q -d ask.pnp 2>/dev/null && [[ $(head -c 8 "$R2/b/ask.reply.pnp-bundle") == PNPRB002 ]] &&
       echo answer >"$R2/b/ans" && as b -q --to ask.reply.pnp-bundle --identity Bob.pnp-id ans 2>/dev/null && cp "$R2/b/ans.pnp" "$R2/a/" &&
       as a -q -d -k ask.pnp.reply.pnp-bundle.key ans.pnp 2>/dev/null && [[ $(cat "$R2/a/ans") == answer ]]' \
    "--reply with a paired v2 bundle: the reply bundle goes inside, and the answer comes back with it"

# ---- drop bundles, the same package layout; drop notices
check 'as b --remote-drop 2 --identity Bob.pnp-id 2>/dev/null && DB=$(ls "$R2/b"/Bob-drop-*.pnp-drop) &&
       [[ $(head -c 8 "$DB") == PNPRD002 && $(head -c 8 "$DB.key") == PNPRK002 ]] &&
       [[ $(size_of "$DB") == $((288 + 2 * SET2 + CSIG)) && $(size_of "$DB.key") == $((96 + 2 + 2 * SLOT2)) ]]' \
    "--remote-drop: a v2 drop bundle (PNPRD002) and its private half (PNPRK002)"
DB=$(ls "$R2/b"/Bob-drop-*.pnp-drop) && DBN=$(basename "$DB")
cp "$DB" "$R2/a/"
check 'as a --to "$DBN" -o dmsg.pnp msg 2>"$T/err" && grep -q "no drop notice beside the bundle" "$T/err" &&
       [[ $(head -c 8 "$R2/a/dmsg.pnp") == PNPRE002 && $(size_of "$R2/a/dmsg.pnp") == $(((1 << 20) + ENV)) ]] &&
       [[ $(head -c 8 "$R2/a/dmsg.pnp.sender.pnp-id") == PNPIS002 ]]' \
    "a drop package is the same layout and size as a paired one (PNPRE002), signed by a new v2 identity; no notice is noted"
cp "$R2/a/dmsg.pnp" "$R2/b/dmsg.pnp"
check 'as b -d dmsg.pnp 2>"$T/err" && cmp -s "$R2/b/dmsg" "$R2/a/msg" && grep -q "named \"anonymous\"" "$T/err" &&
       grep -q "in words: " "$T/err" && [[ $(head -c 8 "$R2/b/dmsg.from.pnp-id.pub") == PNPIK002 ]] &&
       as b --bundle-info "$DB.key" | grep -q "live: 2"' \
    "-d on a v2 drop package: the anonymous signer shown (hex and words), its identity written, the key kept"
# ---- the two layers' processes (src/rlayer.c): each can open nothing and holds only its own pipes (and, encrypting,
# the random source); one that stops stops the run. Under the sanitizers (no seccomp, no Landlock) the read passes.
RD="Operation not permitted"
[[ ${PNP_SANITIZE:-} == 1 ]] && RD=allowed
check 'PNP_TEST_LAYER_PROBE=/etc/hostname as a -q --forget-identity --to "$DBN" -o lp.pnp msg 2>"$T/err" &&
       grep -q "^layer inner probe: read: $RD; files open: [0-9]* [0-9]* [0-9]*$" "$T/err" &&
       grep -q "^layer outer probe: read: $RD; files open: [0-9]* [0-9]* [0-9]*$" "$T/err" && cp "$R2/a/lp.pnp" "$R2/b/" &&
       PNP_TEST_LAYER_PROBE=/etc/hostname as b -q -d -o lp lp.pnp 2>"$T/err" && cmp -s "$R2/b/lp" "$R2/a/msg" &&
       grep -q "^layer inner probe: read: $RD; files open: [0-9]* [0-9]*$" "$T/err" &&
       grep -q "^layer outer probe: read: $RD; files open: [0-9]* [0-9]*$" "$T/err"' \
    "each layer runs in its own process: no file can be opened, only its two pipes are open (encrypting: and the random source)"
check '! PNP_TEST_LAYER_CRASH=outer:4 as a -q --forget-identity --to "$DBN" -o lc.pnp msg 2>"$T/err" &&
       grep -q "the outer layer.s process stopped (exit 9); nothing was written" "$T/err" && [[ ! -e "$R2/a/lc.pnp" ]] &&
       ! PNP_TEST_LAYER_CRASH=inner:3 as b -q -d -o lc lp.pnp 2>"$T/err" &&
       grep -q "the inner layer.s process stopped (exit 9); nothing was written" "$T/err" && [[ ! -e "$R2/b/lc" ]] && no_parts' \
    "a layer process that stops, encrypting or decrypting: the run stops, nothing written, no part files left"
check 'PNP_TEST_WRONG_SIGNER=1 as a -q --forget-identity --to "$DBN" -o dforged.pnp msg 2>/dev/null && cp "$R2/a/dforged.pnp" "$R2/b/" &&
       ! as b -q -d dforged.pnp 2>"$T/err" && grep -q "signature in its sealed header doesn.t match the sender it names" "$T/err" &&
       [[ ! -e "$R2/b/dforged" ]]' \
    "a drop package whose sealed signature isn't the named sender's is refused: nothing written"
check 'as b -q --drop-notice "$DBN" --identity Bob.pnp-id 2>/dev/null && N="$R2/b/$DBN.notice" &&
       [[ $(head -1 "$N") == "-----BEGIN PNP SIGNED MESSAGE-----" ]] && grep -qx "PNP drop notice" "$N" &&
       grep -qx "Retired early: none" "$N" && grep -q "^SHA3-256: [0-9a-f]\{64\}$" "$N" &&
       grep -qx "Drop bundle: $(od -An -tx1 -j 8 -N 16 "$DB" | tr -d " \n")" "$N" && grep -qx "Fingerprint: $(cat "$R2/b/fp")" "$N"' \
    "--drop-notice: a signed notice naming the drop bundle (ID, SHA3-256) and its retired keys"
cp "$R2/b/$DBN.notice" "$R2/a/"
check 'as a --to "$DBN" -o n1.pnp msg 2>"$T/err" && grep -q "drop notice of $NOW, signed by Bob" "$T/err"' \
    "--to finds the notice beside the drop bundle and checks it"
check 'as b -q --retire-drop "$DB.key" --keys 1 2>/dev/null && as b -q --drop-notice "$DBN" --identity Bob.pnp-id -f 2>/dev/null &&
       grep -qx "Retired early: 1" "$R2/b/$DBN.notice" && cp "$R2/b/$DBN.notice" "$R2/a/" &&
       ! as a -q --to "$DBN" -o n2.pnp msg 2>"$T/err" && grep -q "says today.s key, key 1, was retired" "$T/err" && [[ ! -e "$R2/a/n2.pnp" ]]' \
    "a notice listing today's key as retired: --to refuses the bundle"
check 'sed "s/^Retired early: 1/Retired early: none/" "$R2/a/$DBN.notice" >"$R2/a/edited.notice" &&
       ! as a -q --to "$DBN" --notice edited.notice -o n3.pnp msg 2>"$T/err" && grep -q "was changed" "$T/err" && [[ ! -e "$R2/a/n3.pnp" ]]' \
    "an edited notice is refused (its signature)"
check 'as b -q --remote-drop 1 --identity Bob.pnp-id -o "$R2/b" 2>/dev/null && D2=$(ls -t "$R2/b"/Bob-drop-*.pnp-drop | head -1) &&
       as b -q --drop-notice "$(basename "$D2")" --identity Bob.pnp-id 2>/dev/null && cp "$D2" "$R2/a/" &&
       ! as a -q --to "$DBN" --notice "$D2.notice" -o n4.pnp msg 2>"$T/err" && grep -q "about a different drop bundle" "$T/err"' \
    "a notice for another drop bundle is refused: the bundle isn't the owner's current one"

# ---- Remote v1, retired: every v1 file is refused with the reason (made by hand from its layout in
# docs/remote-format.md: pnp no longer writes them), and so are the v1 options
mkdir -p "$R2/old" && cd "$R2/old"
{ printf 'PNPIK001\x00\x50\x00\x00\x03Old'; head -c 125 /dev/zero; } >old.pnp-id.pub
{ printf 'PNPIS001\x00\x50\x00\x00\x03Old'; head -c 189 /dev/zero; } >old.pnp-id
for m in PNPRB001:old.pnp-bundle PNPRS001:old.pnp-bundle.key PNPRD001:old.pnp-drop PNPRC001:old.pnp \
         PNPRA002:oldd.pnp PNPRG001:old.pnp-rsig PNPIU002:old.pnp-id-upgrade; do
    { printf %s "${m%%:*}"; head -c 30000 /dev/zero; } >"${m#*:}"
done
printf '%s\n' "-----BEGIN PNP PUBLIC IDENTITY-----" "Identity: PNP Remote, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s)" \
    "Name: Old" "" "AAAA" "-----END PNP PUBLIC IDENTITY-----" >old.txt
cd - >/dev/null
retired() { grep -q "$1, refused: Remote v1 was retired in pnp 0.1.1-alpha.13" "$T/err" && grep -q "0.1.1-alpha.12 and earlier read it" "$T/err"; }
check '! as old --fingerprint old.pnp-id.pub 2>"$T/err" && retired "a Remote v1 public identity" &&
       ! as old --fingerprint old.pnp-id 2>"$T/err" && retired "a Remote v1 private identity" &&
       ! echo yes | as old --trust old.pnp-id.pub 2>"$T/err" && retired "a Remote v1 public identity" &&
       ! echo yes | as old --trust old.pnp-id-upgrade 2>"$T/err" && retired "an identity upgrade statement (from a Remote v1 identity)" &&
       [[ -z $(ls "$R2/old/state/pnp/identities" 2>/dev/null) ]]' \
    "a Remote v1 identity or upgrade statement is refused, saying v1 was retired and which pnp still reads it"
check '! { cat "$R2/old/old.txt"; echo yes; } | as old --trust - 2>"$T/err" && grep -q "Remote v1 text, refused" "$T/err"' \
    "a Remote v1 identity as text is refused (its first readable line names v1's algorithm)"
check '! as old --bundle-info old.pnp-bundle 2>"$T/err" && retired "a Remote v1 key bundle" &&
       ! as old --bundle-info old.pnp-bundle.key 2>"$T/err" && retired "a Remote v1 private bundle" &&
       ! as old -q --to old.pnp-drop msg 2>"$T/err" && retired "a Remote v1 drop bundle"' \
    "a Remote v1 bundle, private bundle or drop bundle is refused"
check '! as old -q -d old.pnp 2>"$T/err" && retired "a Remote v1 package" && [[ ! -e "$R2/old/old" ]] &&
       ! as old -q -d oldd.pnp 2>"$T/err" && retired "a Remote v1 drop package" &&
       ! as old -q --remote-verify old.pnp-rsig 2>"$T/err" && retired "a Remote v1 signature"' \
    "a Remote v1 package, drop package or signature is refused"
check '! as a -q --remote-format 1 --remote-identity Old 2>"$T/err" && grep -q "remote-format was retired with Remote v1" "$T/err" &&
       [[ ! -e "$R2/a/Old.pnp-id" ]] && ! as a -q --upgrade-identity Alice.pnp-id 2>"$T/err" &&
       grep -q "upgrade-identity was retired with Remote v1" "$T/err" && [[ $(head -c 8 "$R2/a/Alice.pnp-id") == PNPIS002 ]]' \
    "--remote-format and --upgrade-identity are refused, naming the retirement; nothing is made or changed"

# ---- signatures v2
head -c 70000 /dev/urandom >"$R2/a/doc"
check 'as a -q --remote-sign doc --identity Alice.pnp-id 2>/dev/null && [[ $(head -c 8 "$R2/a/doc.pnp-rsig") == PNPRG002 ]] &&
       [[ $(size_of "$R2/a/doc.pnp-rsig") == 30038 ]] && cp "$R2/a/doc" "$R2/a/doc.pnp-rsig" "$R2/b/" &&
       as b --remote-verify doc.pnp-rsig 2>"$T/err" && grep -q "good signature on doc from Alice .* PNP Remote v2" "$T/err"' \
    "--remote-sign: a v2 signature (PNPRG002, 30038 bytes, Ed25519 and SLH-DSA) that checks out"
cp "$R2/b/doc.pnp-rsig" "$R2/b/ed.pnp-rsig" && cp "$R2/b/doc.pnp-rsig" "$R2/b/slh.pnp-rsig" && cp "$R2/b/doc" "$R2/b/ed" && cp "$R2/b/doc" "$R2/b/slh"
flip_byte "$R2/b/ed.pnp-rsig" $((182 + 40))
flip_byte "$R2/b/slh.pnp-rsig" $((182 + 64 + 1000))
check '! as b -q --remote-verify ed.pnp-rsig 2>/dev/null && ! as b -q --remote-verify slh.pnp-rsig 2>/dev/null' \
    "the composite: a changed byte in either half (Ed25519 or SLH-DSA) refuses the signature"
check 'cp "$R2/b/doc.pnp-rsig" "$R2/b/v1.pnp-rsig" && printf 1 | dd of="$R2/b/v1.pnp-rsig" bs=1 seek=7 conv=notrunc 2>/dev/null &&
       ! as b -q --remote-verify v1.pnp-rsig doc 2>"$T/err" && retired "a Remote v1 signature"' \
    "a trusted signer's v2 signature relabelled as v1 (PNPRG001) is refused: no v1 signature is accepted"
printf 'Meet at noon.\n' >"$R2/a/note"
check 'as a -q --remote-sign note --text --identity Alice.pnp-id 2>/dev/null &&
       grep -qx "Signature: PNP Remote v2, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + Ed25519)" "$R2/a/note.pnp-rsig.txt" &&
       grep -qx "Words: $(cat "$R2/a/words")" "$R2/a/note.pnp-rsig.txt" && cp "$R2/a/note.pnp-rsig.txt" "$R2/b/" &&
       [[ $(as b -q --remote-verify note.pnp-rsig.txt) == "Meet at noon." ]] &&
       sed "s/^Words: [a-z]*/Words: zoom/" "$R2/b/note.pnp-rsig.txt" >"$R2/b/w.txt" && ! as b -q --remote-verify w.txt 2>/dev/null' \
    "--remote-sign --text v2: a Words line under the fingerprint, which must match too"

# ---- names: control characters refused in a new name, and shown as "?" wherever a name from a file is printed. Eve's
# name is patched into her identity files (a public identity isn't signed; older pnp, or another program, could
# have made such a name): "E", ESC [ 8 m (conceal), CR, "vil"
mkdir -p "$R2/e"
check '! as e --remote-identity "$(printf "Bad\033[8mName")" 2>"$T/err" && grep -q "control characters" "$T/err" &&
       ! as e --remote-identity "$(printf "Car\rriage")" 2>/dev/null && ! as e --remote-identity "$(printf "C1 \302\233")" 2>/dev/null &&
       ! as e --remote-identity "$(printf "raw \233")" 2>/dev/null && [[ -z $(ls "$R2/e") ]] &&
       as e -q --remote-identity "Ève Zoë" >/dev/null 2>&1' \
    "--remote-identity refuses a name with control characters (C0, C1, a stray byte), and takes UTF-8 text"
as e -q --remote-identity Eve >/dev/null 2>&1
for f in Eve.pnp-id Eve.pnp-id.pub; do
    printf '\011E\033[8m\rvil' | dd of="$R2/e/$f" bs=1 seek=12 conv=notrunc 2>/dev/null
done
EVIL='E?[8m?vil'
noraw() { ! grep -qaF "$(printf '\033[8m')" "$1" && ! grep -qa "$(printf '\r')" "$1"; } # no ESC [ 8 m, no CR
check 'as e --fingerprint Eve.pnp-id.pub >"$T/out" 2>&1 && grep -qF "identity $EVIL (v2 fingerprint)" "$T/out" && noraw "$T/out" &&
       as e --fingerprint --card Eve.pnp-id.pub >"$T/out" 2>&1 && grep -qF "identity: $EVIL" "$T/out" && noraw "$T/out" &&
       as e --export-identity Eve.pnp-id.pub >"$T/out" 2>&1 && noraw "$T/out"' \
    "--fingerprint (and --card, --export-identity): a name with control characters is shown with them as ?"
cp "$R2/e/Eve.pnp-id.pub" "$R2/b/" && cp "$R2/b/Bob.pnp-id.pub" "$R2/e/" && echo yes | as e -q --trust Bob.pnp-id.pub 2>/dev/null
check 'echo yes | as b --trust Eve.pnp-id.pub >"$T/out" 2>&1 && noraw "$T/out" &&
       as e -q --remote-keygen 1 --identity Eve.pnp-id --for Bob.pnp-id.pub -o "$R2/e" 2>/dev/null &&
       as b -q --remote-keygen 1 --identity Bob.pnp-id --for Eve.pnp-id.pub -o "$R2/b" 2>/dev/null &&
       EB=$(ls "$R2/e"/E_*-for-Bob-*.pnp-bundle) && BE=$(ls "$R2/b"/Bob-for-E_*-*.pnp-bundle) &&
       as b --bundle-info "$EB" >"$T/out" 2>&1 && grep -qF "owner: $EVIL" "$T/out" && noraw "$T/out" &&
       as b --bundle-info "$BE" >"$T/out" 2>&1 && grep -qF "for: $EVIL" "$T/out" && noraw "$T/out" &&
       as b --bundle-info "$BE.key" >"$T/out" 2>&1 && grep -qF "for: $EVIL" "$T/out" && noraw "$T/out"' \
    "--bundle-info: the owner's name, and a trusted identity's name on the for: line, shown with control characters as ?"

# ---- the interactive mode: v2, --expect, drop notices, sending; a retired v1 file shown as such
rtui2() { # $1: folder, $2: whose state, $3: keys (printf format); the screen goes to $T/tui.out
    (cd "$1" && printf "$3" | TERM=xterm XDG_STATE_HOME="$2" PNP_TEST_MEDIA="$R2/media" timeout "$GUARD" script -qec "$PNP" \
        "$T/tui.out" >/dev/null 2>&1)
}
mkdir -p "$R2/t" "$R2/media"
TS="$R2/t/state"
rtui2 "$R2/t" "$TS" 'Rj\rTed\r\r\nqq' # R, Make my identity, Ted, no passphrase
check '[[ $(head -c 8 "$R2/t/Ted.pnp-id") == PNPIS002 ]] && grep -q "Remote v2" "$T/tui.out"' \
    "interactive: Make my identity makes a v2 identity by default"
mkdir -p "$R2/t/old" && cp "$R2/old/old.pnp" "$R2/t/old/"
rtui2 "$R2/t/old" "$TS" 'G\rq' # old.pnp, Enter
check 'grep -q "Remote v1 (retired)" "$T/tui.out" && grep -q "v1 was retired, and pnp no longer reads it" "$T/tui.out" &&
       ! grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/tui.out"' \
    "interactive: a Remote v1 file is listed as retired, and Enter on it says so (nothing is opened)"
cp "$R2/a/Alice.pnp-id.pub" "$R2/t/"
rtui2 "$R2/t" "$TS" 'Rjj\r\rj\rzoom\r\ryes\n\nqq' # Trust, from a file, type a fingerprint (wrong), Alice's, yes
check '! [[ -f "$TS/pnp/identities/$(tr -d " " <"$R2/a/fp").pnp-id.pub" ]] && grep -q "expect" "$T/tui.out"' \
    "interactive: Trust with a fingerprint from a second source refuses one that isn't a match"
rtui2 "$R2/t" "$TS" "Rjj\\r\\rj\\r$(cat "$R2/a/words")\\r\\ryes\\n\\nqq"
check '[[ -f "$TS/pnp/identities/$(tr -d " " <"$R2/a/fp").pnp-id.pub" ]] && grep -q "matches the fingerprint you gave" "$T/tui.out"' \
    "interactive: Trust with the fingerprint's words from a second source: compared exactly, then trusted"
cp "$R2/t/Ted.pnp-id.pub" "$R2/b/" && echo yes | as b -q --trust Ted.pnp-id.pub 2>/dev/null
as b -q --remote-keygen 1 --identity Bob.pnp-id --for Ted.pnp-id.pub 2>/dev/null && cp "$R2/b"/Bob-for-Ted-*.pnp-bundle "$R2/t/"
cp "$R2/b/Bob.pnp-id.pub" "$R2/t/" && echo yes | XDG_STATE_HOME="$TS" "$PNP" -q --trust "$R2/t/Bob.pnp-id.pub" 2>/dev/null
echo "from the interactive mode" >"$R2/t/zz.txt"
rtui2 "$R2/t" "$TS" 'GR\r\r\r\r\rj\r\nqq' # zz.txt, R, Send, the bundle, no reply, Ted, size, continue
check '[[ $(head -c 8 "$R2/t/zz.txt.pnp") == PNPRE002 ]] && cp "$R2/t/zz.txt.pnp" "$R2/b/" && as b -q -d zz.txt.pnp 2>/dev/null &&
       cmp -s "$R2/b/zz.txt" "$R2/t/zz.txt"' \
    "interactive: Send with a v2 bundle makes a v2 package (PNPRE002) that Bob decrypts"
cp "$DB" "$DB.key" "$R2/b/Bob.pnp-id" "$R2/t/" 2>/dev/null
rtui2 "$R2/t" "$TS" 'Rjjjjjjjjjj\r\r\r\nqq' # R, Make a drop notice, the drop bundle, the identity
check 'ls "$R2/t"/*.pnp-drop.notice >/dev/null 2>&1 && grep -qx "PNP drop notice" "$R2/t"/*.pnp-drop.notice' \
    "interactive: Make a drop notice signs a notice for the drop bundle"
mkdir -p "$R2/te" && cp "$R2/e/Eve.pnp-id.pub" "$R2/e"/E_*-for-Bob-*.pnp-bundle "$R2/te/"
rawname() { grep -qaF "E$(printf '\033[8m')" "$1"; } # the name's raw bytes on the screen
rtui2 "$R2/te" "$TS" 'G\r\r\nq' # Eve.pnp-id.pub (the last entry), Enter, Show its fingerprint
check 'grep -qF "identity $EVIL (v2 fingerprint)" "$T/tui.out" && ! rawname "$T/tui.out"' \
    "interactive: an identity's fingerprint shows a name with control characters as ?"
rtui2 "$R2/te" "$TS" 'Gk\r\nq' # the bundle above it, Enter: its details
check 'grep -qF "owner: $EVIL" "$T/tui.out" && ! rawname "$T/tui.out"' \
    "interactive: a bundle's details show its owner's name with control characters as ?"
