# PNP Remote, bundles and packages (tests/remote/common.sh has the set-up): key bundles, sending and receiving, the
# sealed sender header, both layers' tags, the layer processes, single use, the sandbox, size and expiry, locked
# identities and bundles, several files in one package, replies. Bob makes bundles for Alice; Alice sends him packages.
source "$R/tests/remote/common.sh"
people
trust a Bob && trust c Bob && trust b Alice

# ---- key bundles
check '! as b -q --remote-keygen 1 --identity Bob.pnp-id 2>"$T/err" && grep -q "needs --identity" "$T/err"' \
    "--remote-keygen needs --for (one bundle per correspondent)"
check '! as b -q --remote-keygen 1 --identity Bob.pnp-id --for Carol.pnp-id.pub 2>"$T/err" &&
       grep -q "isn.t trusted yet" "$T/err" && [[ -z $(ls "$RD/b" | grep pnp-bundle) ]]' \
    "--remote-keygen refuses to make a bundle for an identity that isn't trusted"
check '! as b -q --remote-keygen 1 --identity Bob.pnp-id.pub --for Alice.pnp-id.pub 2>"$T/err" &&
       grep -q "needs your private one" "$T/err"' \
    "--remote-keygen needs the owner's private identity"
check 'as b -q --remote-keygen 3 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>"$T/err" &&
       BA=$(ls "$RD/b"/Bob-for-Alice-*.pnp-bundle) && [[ -f $BA.key ]] &&
       [[ $(head -c 8 "$BA") == PNPRB003 && $(head -c 8 "$BA.key") == PNPRS003 && $(stat -c %a "$BA.key") == 600 ]] &&
       [[ $(size_of "$BA") == $((BHDR + 3 * SET + SIG)) && $(size_of "$BA.key") == $((96 + 3 + 3 * SLOT)) ]]' \
    "--remote-keygen 3: a public bundle (PNPRB003: 2880-byte header, 3 key sets, signature) and a private one (PNPRS003, 600: header, 3 state bytes, 3 slots)"
BA=$(ls "$RD/b"/Bob-for-Alice-*.pnp-bundle) && BAN=$(basename "$BA")
cp "$BA" "$RD/a/" && cp "$BA" "$RD/c/"
mkdir -p "$RD/one"
check 'as b --remote-keygen 1 --identity Bob.pnp-id --for Alice.pnp-id.pub -o "$RD/one" 2>"$T/err" &&
       grep -q "making 1 key set (" "$T/err" && grep -q "1 key, each opens one package" "$T/err" && ! grep -q "1 keys" "$T/err"' \
    "--remote-keygen 1 says 1 key, not 1 keys"
check 'as b --bundle-info "$BA.key" >"$T/out" && grep -q "keys: 3, used and destroyed: 0, left: 3" "$T/out" && grep -q "(Remote v3)" "$T/out" &&
       as a --bundle-info "$BAN" >"$T/out" && grep -q "owner: Bob" "$T/out" && grep -q "keys: 3, used by you: 0" "$T/out" &&
       grep -q "owner.s fingerprint (v3): $(cat "$RD/b/fp")" "$T/out" && grep -q "in words: $(cat "$RD/b/words")" "$T/out" &&
       grep -q "expires: $(date -u -d "+365 days" +%Y-%m-%d)" "$T/out"' \
    "--bundle-info shows both sides' view, the owner's fingerprint in hex and words; a bundle expires after a year by default"

# ---- packages
head -c 300000 /dev/urandom >"$RD/a/msg"
check '! as a -q --to "$BAN" msg 2>"$T/err" && grep -q "needs --identity" "$T/err" && [[ ! -e "$RD/a/msg.pnp" ]]' \
    "--to needs the sender's identity: every package is signed"
check '! as c -q --to "$BAN" --identity Carol.pnp-id msg 2>"$T/err" && grep -q "made for someone else" "$T/err"' \
    "--to refuses a bundle made for someone else (each correspondent has their own)"
check 'as a -q --to "$BAN" --identity Alice.pnp-id msg 2>"$T/err" &&
       grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/err" && grep -q "meet first" "$T/err" &&
       [[ $(head -c 8 "$RD/a/msg.pnp") == PNPRE003 && $(size_of "$RD/a/msg.pnp") == $(((1 << 20) + ENV)) ]] &&
       ! grep -qa Alice "$RD/a/msg.pnp" && hexof "$RD/a/msg.pnp" >"$T/pkg.hex" &&
       ! grep -qF "$(head -c 141 "$RD/a/Alice.pnp-id.pub" | tail -c 64 | hexof)" "$T/pkg.hex" &&
       ! grep -qF "$(head -c 190 "$RD/a/Alice.pnp-id.pub" | tail -c 49 | hexof)" "$T/pkg.hex" &&
       ! grep -qF "$(tail -c 64 "$RD/a/Alice.pnp-id.pub" | hexof)" "$T/pkg.hex"' \
    "--to: a package (PNPRE003, n + 77143 bytes), with the warning even under -q; the sender's name and keys (SLH-DSA, P-384, ML-DSA) nowhere in the clear"
check 'as a --bundle-info "$BAN" | grep -q "used by you: 1, left: 2"' "the sender records the key as used"
for f in msg copy bad bad2; do cp "$RD/a/msg.pnp" "$RD/b/$f.pnp"; done
flip_byte "$RD/b/bad.pnp" $((ENV + 5000))
flip_byte "$RD/b/bad2.pnp" $((HDR + 30000))
check 'as b -q --verify msg.pnp 2>"$T/err" && grep -q "WARNING" "$T/err" && [[ ! -e "$RD/b/msg" ]] &&
       as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "--verify on a package checks it, writes nothing and keeps the key"
check '! as b -q -d bad.pnp 2>"$T/err" && grep -q "integrity check failed" "$T/err" && [[ ! -e "$RD/b/bad" ]] &&
       ! as b -q -d bad2.pnp 2>"$T/err" && [[ ! -e "$RD/b/bad2" ]] && as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "a changed byte in the container or the sealed header is refused before anything is decrypted; the key kept"
SEAL=$HDR # the sealed header: kind 0, SLH-DSA key 1, P-384 key 65, ML-DSA key 114, name length 2706, name 2707, padding,
# the signature 2771 (ECDSA, then ML-DSA at 2867, SLH-DSA at 7494), the end 37286; then the inner tag, then the outer
check '(for off in 0 1 66 115 2706 2707 2750 $((2771 + 10)) $((2867 + 500)) $((7494 + 1000)) 37285 37286 37301 37302 37317; do
           cp "$RD/a/msg.pnp" "$RD/b/sealed.pnp" && flip_byte "$RD/b/sealed.pnp" $((SEAL + off)) &&
           ! as b -q -d sealed.pnp 2>"$T/err.$off" && [[ ! -e "$RD/b/sealed" ]] && cmp -s "$T/err.$off" "$T/err.0" || exit 1
       done) && grep -q "integrity check of its sealed header failed" "$T/err.0" &&
       ! grep -q Alice "$T/err.0" && as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "any change to the sealed header (kind, keys, name length, name, padding, signature) or either layer's tag on it: one error, the key kept"
check 'for at in 32 17 16 1; do cp "$RD/a/msg.pnp" "$RD/b/tag.pnp" && flip_byte "$RD/b/tag.pnp" $(($(size_of "$RD/a/msg.pnp") - at)) &&
           ! as b -q -d tag.pnp 2>"$T/err.t$at" && grep -q "integrity check failed" "$T/err.t$at" && [[ ! -e "$RD/b/tag" ]] || exit 1
       done && as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "either layer's tag on the container (inner: the 32nd to 17th bytes from the end; outer: the last 16) changed: refused, the key kept"
check 'cp "$RD/a/msg.pnp" "$RD/b/old.pnp" && printf 2 | dd of="$RD/b/old.pnp" bs=1 seek=7 conv=notrunc 2>/dev/null &&
       ! as b -q -d old.pnp 2>"$T/err" && retired2 "a Remote v2 package" && [[ ! -e "$RD/b/old" ]] &&
       as b --bundle-info "$BA.key" | grep -q "destroyed: 0"' \
    "a package relabelled as Remote v2 (PNPRE002) is refused as retired, the key kept"
check 'as b -q -d msg.pnp 2>"$T/err" && cmp -s "$RD/b/msg" "$RD/a/msg" && grep -q "WARNING" "$T/err" &&
       as b --bundle-info "$BA.key" | grep -q "used and destroyed: 1, left: 2"' \
    "-d: both tags, then the composite signature over the container as it is on disk, then decrypted; the key destroyed"
check '[[ $(od -An -v -tx1 -j $((96 + 3)) -N $SLOT "$BA.key" | tr -d " \n" | tr -d 0) == "" ]] &&
       [[ $(od -An -tx1 -j 96 -N 1 "$BA.key" | tr -d " ") == 01 ]]' \
    "the used key's slot is overwritten with zeros in place and its state byte set"
check '! as b -q -d -o again copy.pnp 2>"$T/err" && grep -q "already used and destroyed" "$T/err" && [[ ! -e "$RD/b/again" ]]' \
    "a second package for the same key (a copy) is refused: each key opens one package"
check 'PNP_TEST_WRONG_SIGNER=1 as a -q --to "$BAN" --identity Alice.pnp-id -o forged.pnp msg 2>/dev/null && cp "$RD/a/forged.pnp" "$RD/b/" &&
       ! as b -q -d forged.pnp 2>"$T/err" && grep -q "isn.t signed by the identity its bundle was made for" "$T/err" &&
       ! grep -q Alice "$T/err" &&
       [[ ! -e "$RD/b/forged" ]] && as b --bundle-info "$BA.key" | grep -q "used and destroyed: 1, left: 2"' \
    "a sealed header naming someone other than the bundle's identity is refused before the container is read (unnamed)"

# ---- single use with two pnp at once, and a key that can't be destroyed (remote.c bkey_lock, bkey_destroy_fd)
# until COND: COND checked every 0.05 s, up to 2 minutes (a guard, not a timing assumption: it waits for a condition)
until_ok() { local i; for ((i = 0; i < 2400; i++)); do eval "$1" && return 0; sleep 0.05; done; return 1; }
BL=$(bundle Bob Alice 1) && BLN=$(basename "$BL")
cp -a "$RD/a/state" "$RD/a/state.keep" # two packages for the one key: the sender's record of it forgotten in between
as a -q --to "$BLN" --identity Alice.pnp-id -o race1.pnp msg 2>/dev/null
rm -rf "$RD/a/state" && mv "$RD/a/state.keep" "$RD/a/state"
as a -q --to "$BLN" --identity Alice.pnp-id -o race2.pnp msg 2>/dev/null
cp "$RD/a/race1.pnp" "$RD/a/race2.pnp" "$RD/b/"
mkfifo "$T/release"
flock -x "$BL.key" cat "$T/release" >/dev/null & # another holder of the bundle's lock, until a line is written
holder=$!
until_ok '! flock -n "$BL.key" true'
for i in 1 2; do (as b -d race$i.pnp 2>"$T/race$i.err"; echo $? >"$T/race$i.rc") & done
check 'until_ok "grep -q \"waiting for another pnp to finish with\" \"\$T/race1.err\" &&
                grep -q \"waiting for another pnp to finish with\" \"\$T/race2.err\"" &&
       [[ ! -e "$RD/b/race1" && ! -e "$RD/b/race2" ]]' \
    "two decrypts with the same paired key at once both wait for the private bundle's lock before reading the key"
echo >"$T/release"
wait
check '[[ $(cat "$T/race1.rc" "$T/race2.rc" | sort | tr "\n" " ") == "0 1 " ]] &&
       w=$(grep -l "^0" "$T/race1.rc" "$T/race2.rc") && w=${w##*race} && w=${w%.rc} && l=$((3 - w)) &&
       cmp -s "$RD/b/race$w" "$RD/a/msg" && [[ ! -e "$RD/b/race$l" ]] &&
       grep -q "already used and destroyed" "$T/race$l.err" && as b --bundle-info "$BL.key" | grep -q "used and destroyed: 1, left: 0"' \
    "once the lock is free, one of them decrypts and destroys the key; the other then finds it destroyed and writes nothing"
BW=$(bundle Bob Alice 2) && BWN=$(basename "$BW")
as a -q --to "$BWN" --identity Alice.pnp-id -o w1.pnp msg 2>/dev/null && cp "$RD/a/w1.pnp" "$RD/b/"
if ((EUID)); then # root writes to a file whatever its mode
    check 'chmod 400 "$BW.key" && { ! as b -q -d w1.pnp 2>"$T/err"; r=$?; as b -q --verify w1.pnp 2>/dev/null; v=$?
           chmod 600 "$BW.key"; ((r == 0 && v == 0)); } && grep -q "can.t be opened for writing" "$T/err" &&
           grep -q "nothing was decrypted and the key was kept" "$T/err" && [[ ! -e "$RD/b/w1" ]] &&
           as b --bundle-info "$BW.key" | grep -q "used and destroyed: 0"' \
        "a private bundle pnp can't write to: -d refuses before decrypting (the key couldn't be destroyed); --verify still reads it"
else
    echo "SKIP read-only private bundle check (running as root)"
fi
check 'PNP_TEST_DESTROY_FAIL=slot as b -d w1.pnp 2>"$T/err" && cmp -s "$RD/b/w1" "$RD/a/msg" &&
       grep -q "SECURITY WARNING: w1.pnp was decrypted, but key 1 in .*could NOT be destroyed" "$T/err" &&
       grep -q "key 1 NOT destroyed (see the security warning)" "$T/err" && ! grep -q "key 1 destroyed" "$T/err" &&
       PNP_TEST_DESTROY_FAIL=slot as b -q -d w1.pnp -o w1q 2>"$T/err" && grep -q "SECURITY WARNING" "$T/err" &&
       as b --bundle-info "$BW.key" | grep -q "used and destroyed: 0"' \
    "decrypted, but the key couldn't be destroyed: the output is kept and a SECURITY WARNING says so (even under -q)"
check 'PNP_TEST_DESTROY_FAIL=state as b -q -d -f w1.pnp 2>"$T/err" && cmp -s "$RD/b/w1" "$RD/a/msg" &&
       grep -q "warning: key 1 in .*was overwritten with zeros, but its state byte couldn.t be set" "$T/err" &&
       ! grep -q "SECURITY WARNING" "$T/err" &&
       [[ $(od -An -v -tx1 -j $((96 + 2)) -N $SLOT "$BW.key" | tr -d " \n" | tr -d 0) == "" ]] &&
       [[ $(od -An -tx1 -j 96 -N 1 "$BW.key" | tr -d " ") == 00 ]]' \
    "stopped between zeroing a key's slot and setting its state byte: the key is gone (a warning, not a security one)"
check '! as b -q -d -o w1again w1.pnp 2>"$T/err" && [[ ! -e "$RD/b/w1again" ]] &&
       grep -q "key 1 of this bundle was destroyed (its slot is all zeros: the run that destroyed it stopped before marking it, which has now been done)" "$T/err" &&
       [[ $(od -An -tx1 -j 96 -N 1 "$BW.key" | tr -d " ") == 01 ]] && as b --bundle-info "$BW.key" | grep -q "used and destroyed: 1, left: 1"' \
    "the next decrypt sees the zeroed slot: says the key was destroyed (not damaged) and sets its state byte"

# ---- the sandbox: once the files are open, a remote command can't touch anything outside their folders
PNP_TEST_PROBE=/etc/hostname as b -q --verify copy.pnp 2>"$T/probe"
if [[ -z "${PNP_SANITIZE:-}" ]] && grep -q "Permission denied" "$T/probe"; then
    check 'grep -q "probe read /etc/hostname: Permission denied" "$T/probe" && grep -q "probe create: Permission denied" "$T/probe"' \
        "a remote decrypt is fenced in (Landlock): nothing outside its folders can be read or made"
else
    echo "SKIP remote fence check (no Landlock in this kernel, or a sanitizer build)"
fi

# ---- the two layers' processes (src/rlayer.c): each can open nothing and holds only its own pipes (and, encrypting,
# the random source); one that stops stops the run. Under the sanitizers (no seccomp, no Landlock) the read passes.
BL=$(bundle Bob Alice 2) && BLN=$(basename "$BL")
RDN="Operation not permitted"
[[ ${PNP_SANITIZE:-} == 1 ]] && RDN=allowed
check 'PNP_TEST_LAYER_PROBE=/etc/hostname as a -q --to "$BLN" --identity Alice.pnp-id -o lp.pnp msg 2>"$T/err" &&
       grep -q "^layer inner probe: read: $RDN; files open: [0-9]* [0-9]* [0-9]*$" "$T/err" &&
       grep -q "^layer outer probe: read: $RDN; files open: [0-9]* [0-9]* [0-9]*$" "$T/err" && cp "$RD/a/lp.pnp" "$RD/b/" &&
       ! PNP_TEST_LAYER_CRASH=inner:3 as b -q -d -o lc lp.pnp 2>"$T/err" &&
       grep -q "the inner layer.s process stopped (exit 9); nothing was written" "$T/err" && [[ ! -e "$RD/b/lc" ]] && no_parts &&
       PNP_TEST_LAYER_PROBE=/etc/hostname as b -q -d -o lp lp.pnp 2>"$T/err" && cmp -s "$RD/b/lp" "$RD/a/msg" &&
       grep -q "^layer inner probe: read: $RDN; files open: [0-9]* [0-9]*$" "$T/err" &&
       grep -q "^layer outer probe: read: $RDN; files open: [0-9]* [0-9]*$" "$T/err"' \
    "each layer runs in its own process: no file can be opened, only its two pipes are open (encrypting: and the random source); one stopping while decrypting writes nothing and keeps the key"
check '! PNP_TEST_LAYER_CRASH=outer:4 as a -q --to "$BLN" --identity Alice.pnp-id -o lc.pnp msg 2>"$T/err" &&
       grep -q "the outer layer.s process stopped (exit 9); nothing was written" "$T/err" && [[ ! -e "$RD/a/lc.pnp" ]] && no_parts' \
    "a layer process that stops while encrypting: the run stops, nothing written, no part files left"

# ---- the outer layer's Keccak-free path: pnp-test's outer worker runs with keccak.c's trap set (lifted only around
# Classic McEliece's calls), so every package above was made and opened without any other Keccak call there. Each
# mutation adds one (PNP_TEST_KECCAK_MUTATE): the McEliece key hashed in the worker, or SHAKE256 beside the combiner.
BK=$(bundle Bob Alice 3) && BKN=$(basename "$BK")
TRAPPED="the outer layer.s process made a Keccak call where the test build.s trap forbids one"
check 'for m in pkh combiner; do ! PNP_TEST_KECCAK_MUTATE=$m as a -q --to "$BKN" --identity Alice.pnp-id -o kt.pnp msg 2>"$T/err" &&
           grep -q "$TRAPPED" "$T/err" && [[ ! -e "$RD/a/kt.pnp" ]] && no_parts || exit 1; done' \
    "a Keccak call in the outer worker (the McEliece key hashed there, SHAKE256 beside the combiner) stops the run: nothing written"
check 'as a -q --to "$BKN" --identity Alice.pnp-id -o kt.pnp msg 2>/dev/null && cp "$RD/a/kt.pnp" "$RD/b/" &&
       ! PNP_TEST_KECCAK_MUTATE=combiner as b -q -d -o kt kt.pnp 2>"$T/err" && grep -q "$TRAPPED" "$T/err" &&
       [[ ! -e "$RD/b/kt" ]] && no_parts && as b -q -d -o kt kt.pnp 2>/dev/null && cmp -s "$RD/b/kt" "$RD/a/msg"' \
    "receiving too: SHAKE256 beside the outer combiner stops the run, nothing written, the key kept (it opens afterwards)"

# ---- running out, expiry, size
check 'as a -q --to "$BAN" --identity Alice.pnp-id -o m2.pnp --size 2M msg 2>/dev/null &&
       [[ $(size_of "$RD/a/m2.pnp") == $(((2 << 20) + ENV)) ]]' \
    "--size sets the container's size"
check '! as a -q --to "$BAN" --identity Alice.pnp-id -o m3.pnp msg 2>"$T/err" && grep -q "every key of this bundle has been used" "$T/err" &&
       [[ ! -e "$RD/a/m3.pnp" ]]' \
    "a used-up bundle is refused: ask for a new one"
cp "$RD/a/m2.pnp" "$RD/b/"
check 'as b -q -d m2.pnp 2>/dev/null && cmp -s "$RD/b/m2" "$RD/a/msg"' "the --size package decrypts"
check 'B10=$(bundle Bob Alice 1 --expires 10)' "--expires DAYS"
B10=$(ls -t "$RD/b"/Bob-for-Alice-*.pnp-bundle | head -1)
check '! PNP_TEST_NOW=$(date -u -d "+11 days" +%Y-%m-%d) as a -q --to "$(basename "$B10")" --identity Alice.pnp-id -o m4.pnp msg 2>"$T/err" &&
       grep -q "expired on $(date -u -d "+10 days" +%Y-%m-%d)" "$T/err" && [[ ! -e "$RD/a/m4.pnp" ]]' \
    "an expired bundle is refused"
check 'BI=$(bundle Bob Alice 1 --indefinite) && as b --bundle-info "$BI.key" | grep -q "expires: never"' \
    "--indefinite: a bundle with no expiry date"
check '! as b -q --remote-keygen 1 --indefinite --expires 5 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>/dev/null' \
    "--expires and --indefinite don't go together"

# ---- a damaged bundle, an untrusted owner
cp "$B10" "$RD/a/damaged.pnp-bundle"
flip_byte "$RD/a/damaged.pnp-bundle" 1000
check '! as a -q --to damaged.pnp-bundle --identity Alice.pnp-id -o m5.pnp msg 2>"$T/err" && grep -q "signature doesn.t match" "$T/err"' \
    "a bundle changed in transit is refused (its owner's signature)"
mv "$RD/a/state/pnp/identities" "$RD/a/ids-aside"
check '! as a -q --to "$(basename "$B10")" --identity Alice.pnp-id -o m5.pnp msg 2>"$T/err" && grep -q "isn.t trusted yet" "$T/err"' \
    "a bundle whose owner isn't trusted is refused"
rm -rf "$RD/a/state/pnp/identities" && mv "$RD/a/ids-aside" "$RD/a/state/pnp/identities" # pnp made an empty one meanwhile

# ---- passphrases on the private identity and the private bundle
echo "correct horse battery staple remote" >"$RD/pass"
echo "wrong" >"$RD/wrong"
check 'as a -q --remote-identity Alice2 --protect --kdf-memory 8 --passphrase-file "$RD/pass" >/dev/null 2>&1 &&
       [[ $(head -c 8 "$RD/a/Alice2.pnp-id") == PNPIP003 ]] &&
       ! as a --fingerprint Alice2.pnp-id 2>/dev/null && as a --fingerprint Alice2.pnp-id.pub >/dev/null' \
    "--remote-identity --protect: a locked private identity (PNPIP003)"
cp "$RD/a/Alice2.pnp-id.pub" "$RD/b/" && trust b Alice2
check 'BP=$(bundle Bob Alice2 1 --protect --kdf-memory 8 --passphrase-file "$RD/pass") && [[ $(head -c 8 "$BP.key") == PNPRP003 ]] &&
       [[ $(size_of "$BP.key") == $((96 + 52 + 1 + SLOT)) ]]' \
    "--remote-keygen --protect: a locked private bundle (PNPRP003, with the protection block)"
BP=$(ls "$RD/b"/Bob-for-Alice2-*.pnp-bundle)
cp "$BP" "$RD/a/"
check '! as a -q --to "$(basename "$BP")" --identity Alice2.pnp-id --passphrase-file "$RD/wrong" -o p.pnp msg 2>"$T/err" &&
       grep -q "wrong passphrase" "$T/err" &&
       as a -q --to "$(basename "$BP")" --identity Alice2.pnp-id --passphrase-file "$RD/pass" -o p.pnp msg 2>/dev/null' \
    "a locked private identity signs only with its passphrase"
cp "$RD/a/p.pnp" "$RD/b/"
check '! as b -q -d --passphrase-file "$RD/wrong" p.pnp 2>"$T/err" && grep -q "wrong passphrase" "$T/err" && [[ ! -e "$RD/b/p" ]] &&
       as b -q -d --passphrase-file "$RD/pass" p.pnp 2>/dev/null && cmp -s "$RD/b/p" "$RD/a/msg" &&
       [[ $(od -An -tx1 -j $((96 + 52)) -N 1 "$BP.key" | tr -d " ") == 01 ]]' \
    "a locked private bundle decrypts only with its passphrase, and its slot is destroyed after"

# ---- several files in one package: names inside, decrypted into a new folder
BM=$(bundle Bob Alice 3) && BMN=$(basename "$BM")
mkdir -p "$RD/a/x" "$RD/a/y" && echo one >"$RD/a/one.txt" && : >"$RD/a/empty" && head -c 300000 /dev/urandom >"$RD/a/big.bin"
echo x >"$RD/a/x/same" && echo y >"$RD/a/y/same"
check '! as a -q --to "$BMN" --identity Alice.pnp-id x/same y/same 2>"$T/err" && grep -q "two files are named same" "$T/err" &&
       [[ ! -e "$RD/a/x/same+1.pnp" ]] && as a --bundle-info "$BMN" | grep -q "used by you: 0"' \
    "--to with two files of the same name is refused before a key is taken"
check 'as a -q --to "$BMN" --identity Alice.pnp-id one.txt empty big.bin 2>/dev/null &&
       [[ $(head -c 8 "$RD/a/one.txt+2.pnp") == PNPRE003 && $(size_of "$RD/a/one.txt+2.pnp") == $(((1 << 20) + ENV)) ]] &&
       ! grep -q "big.bin" "$RD/a/one.txt+2.pnp"' \
    "--to with several files: one package (FIRST+N.pnp), the names inside encrypted"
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

# ---- files from many folders: every folder goes into the fence (none left out, the fence never skipped), and what
# would fail the send is refused before a key is taken
BF=$(bundle Bob Alice 3) && BFN=$(basename "$BF")
for i in $(seq 14); do mkdir -p "$RD/far$i" && head -c $((1000 * i)) /dev/urandom >"$RD/far$i/part$i"; done
FAR=(); for i in $(seq 14); do FAR+=("$RD/far$i/part$i"); done
far_ok() { # far_ok PKG N: Bob gets PKG and finds every one of the N files in it, as sent
    cp "$RD/a/$1" "$RD/b/" && as b -q -d "$1" 2>/dev/null || return 1
    local i; for i in $(seq "$2"); do cmp -s "$RD/b/${1%.pnp}/part$i" "$RD/far$i/part$i" || return 1; done
    [[ $(ls -A "$RD/b/${1%.pnp}" | wc -l) == "$2" ]]
}
check 'PNP_TEST_PROBE=/etc/hostname as a -q --to "$BFN" --identity Alice.pnp-id -o far12.pnp "${FAR[@]:0:12}" 2>"$T/err" &&
       grep -q "^probe read /etc/hostname: " "$T/err" && grep -q "^probe create: " "$T/err" &&
       as a --bundle-info "$BFN" | grep -q "used by you: 1, left: 2" && far_ok far12.pnp 12' \
    "--to with 12 files from 12 folders outside the current one: fenced in (every folder allowed), sent with one key, every file received"
check 'PNP_TEST_PROBE=/etc/hostname as a -q --to "$BFN" --identity Alice.pnp-id -o far14.pnp "${FAR[@]}" 2>"$T/err" &&
       grep -q "^probe read /etc/hostname: " "$T/err" && grep -q "^probe create: " "$T/err" &&
       as a --bundle-info "$BFN" | grep -q "used by you: 2, left: 1" && far_ok far14.pnp 14' \
    "--to with 14 files from 14 folders: the fence is still put up, one key used, every file received"
if [[ -z "${PNP_SANITIZE:-}" ]] && grep -q "Permission denied" "$T/probe"; then
    check 'grep -q "probe read /etc/hostname: Permission denied" "$T/err" && grep -q "probe create: Permission denied" "$T/err"' \
        "that fence keeps the run inside its folders (Landlock): nothing outside them can be read or made"
fi
head -c $((1 << 20)) /dev/urandom >"$RD/a/huge"
check '! as a -q --to "$BFN" --identity Alice.pnp-id -o small.pnp --size 1M "${FAR[@]}" huge 2>"$T/err" &&
       grep -q "the files don.t fit: a remote package holds at most n - 40 bytes" "$T/err" && [[ ! -e "$RD/a/small.pnp" ]] &&
       as a --bundle-info "$BFN" | grep -q "used by you: 2, left: 1" && no_parts' \
    "--size too small for the files is refused before a key is taken"

# ---- --reply on a paired package: a bundle for the answer goes inside
cp "$RD/a/msg" "$RD/a/ask"
check 'B2=$(bundle Bob Alice 1) && as a -q --to "$(basename "$B2")" --identity Alice.pnp-id --reply 1 ask 2>/dev/null &&
       [[ -f "$RD/a/ask.pnp.reply.pnp-bundle.key" && ! -e "$RD/a/ask.pnp.reply.pnp-bundle" ]] && cp "$RD/a/ask.pnp" "$RD/b/" &&
       as b -q -d ask.pnp 2>/dev/null && [[ $(head -c 8 "$RD/b/ask.reply.pnp-bundle") == PNPRB003 ]] &&
       echo answer >"$RD/b/ans" && as b -q --to ask.reply.pnp-bundle --identity Bob.pnp-id ans 2>/dev/null && cp "$RD/b/ans.pnp" "$RD/a/" &&
       as a -q -d -k ask.pnp.reply.pnp-bundle.key ans.pnp 2>/dev/null && [[ $(cat "$RD/a/ans") == answer ]]' \
    "--reply on a paired package: the reply bundle goes inside, and the answer comes back with it"
