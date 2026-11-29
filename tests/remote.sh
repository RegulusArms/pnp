# PNP Remote (docs/remote.md): identities, trust, key bundles, remote packages. Sourced by tests/run.sh, which
# provides check, $PNP, $B and $T. Alice, Bob and Carol each have their own state folder (trusted identities,
# spent keys); Bob makes bundles for Alice, Alice sends him packages. Key generation (~1.5 s per key set) and
# signing (~5 s per package) are slow by design, so the bundles are small and the packages few.

RD="$T/remote"
rm -rf "$RD" && mkdir -p "$RD"/{a,b,c}
as() { local who=$1; shift; (cd "$RD/$who" && XDG_STATE_HOME="$RD/$who/state" "$PNP" "$@"); }
size_of() { stat -c %s "$1"; }
SET=1380912  # one key set: McEliece 1357824 + FrodoKEM 21520 + ML-KEM 1568
SLOT=64056   # its slot: 3 public-key hashes (96) + 17704 + 43088 + 3168
SIG=29792    # an SLH-DSA-SHAKE-256s signature
PKG_HDR=23508

# ---- identities
check 'as a --remote-identity Alice >"$RD/a/fp" 2>"$T/err" && as b -q --remote-identity Bob >"$RD/b/fp" &&
       as c -q --remote-identity Carol >"$RD/c/fp" &&
       [[ $(head -c 8 "$RD/a/Alice.pnp-id") == PNPIS001 && $(head -c 8 "$RD/a/Alice.pnp-id.pub") == PNPIK001 ]] &&
       [[ $(stat -c %a "$RD/a/Alice.pnp-id") == 600 && $(stat -c %a "$RD/a/Alice.pnp-id.pub") == 644 ]] &&
       [[ $(size_of "$RD/a/Alice.pnp-id") == 205 && $(size_of "$RD/a/Alice.pnp-id.pub") == 141 ]] &&
       grep -Eq "^([0-9a-f]{4} ){15}[0-9a-f]{4}$" "$RD/a/fp" && grep -q "identity key from" "$T/err"' \
    "--remote-identity: a private identity (PNPIS001, 600) and a public one (PNPIK001, 644), and a 256-bit fingerprint in 16 groups"
check '[[ $(as a --fingerprint Alice.pnp-id.pub) == "identity Alice: $(cat "$RD/a/fp")" ]] &&
       [[ $(as a --fingerprint Alice.pnp-id) == "identity Alice: $(cat "$RD/a/fp")" ]]' \
    "--fingerprint gives the same fingerprint from the public and the private identity"
check '! as a -q --remote-identity Alice 2>/dev/null' "--remote-identity doesn't replace an identity (without -f)"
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
check '! as b -q --remote-keygen 1 --identity Bob.pnp-id 2>"$T/err" && grep -q "needs --identity" "$T/err"' \
    "--remote-keygen needs --for (one bundle per correspondent)"
check '! as b -q --remote-keygen 1 --identity Bob.pnp-id --for Carol.pnp-id.pub 2>"$T/err" &&
       grep -q "isn.t trusted yet" "$T/err" && [[ -z $(ls "$RD/b" | grep pnp-bundle) ]]' \
    "--remote-keygen refuses to make a bundle for an identity that isn't trusted"
check '! as b -q --remote-keygen 1 --identity Bob.pnp-id.pub --for Alice.pnp-id.pub 2>"$T/err" &&
       grep -q "needs your private one" "$T/err"' \
    "--remote-keygen needs the owner's private identity"
check 'as b -q --remote-keygen 2 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>"$T/err" &&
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
check 'as b -q --remote-keygen 1 --expires 10 --identity Bob.pnp-id --for Alice.pnp-id.pub -o "$RD/b" 2>/dev/null' \
    "--expires DAYS"
B10=$(ls -t "$RD/b"/Bob-for-Alice-*.pnp-bundle | head -1)
cp "$B10" "$RD/a/"
check '! PNP_TEST_NOW=$(date -u -d "+11 days" +%Y-%m-%d) as a -q --to "$(basename "$B10")" --identity Alice.pnp-id -o m4.pnp msg 2>"$T/err" &&
       grep -q "expired on $(date -u -d "+10 days" +%Y-%m-%d)" "$T/err" && [[ ! -e "$RD/a/m4.pnp" ]]' \
    "an expired bundle is refused"
check 'as b -q --remote-keygen 1 --indefinite --identity Bob.pnp-id --for Alice.pnp-id.pub 2>/dev/null &&
       as b --bundle-info "$(ls -t "$RD/b"/Bob-for-Alice-*.pnp-bundle.key | head -1)" | grep -q "expires: never"' \
    "--indefinite: a bundle with no expiry date"
check '! as b -q --remote-keygen 1 --indefinite --expires 5 --identity Bob.pnp-id --for Alice.pnp-id.pub 2>/dev/null' \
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
check 'as a -q --remote-identity Alice2 --protect --kdf-memory 8 --passphrase-file "$RD/pass" >/dev/null 2>&1 &&
       [[ $(head -c 8 "$RD/a/Alice2.pnp-id") == PNPIP001 ]] &&
       ! as a --fingerprint Alice2.pnp-id 2>/dev/null && as a --fingerprint Alice2.pnp-id.pub >/dev/null' \
    "--remote-identity --protect: a locked private identity (PNPIP001)"
cp "$RD/a/Alice2.pnp-id.pub" "$RD/b/" && echo yes | as b -q --trust Alice2.pnp-id.pub 2>/dev/null
check 'as b -q --remote-keygen 1 --identity Bob.pnp-id --for Alice2.pnp-id.pub --protect --kdf-memory 8 --passphrase-file "$RD/pass" 2>/dev/null &&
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
check '[[ $(head -c 8 "$RD/d/Dana.pnp-id") == PNPIS001 && -f "$RD/d/Dana.pnp-id.pub" ]] && grep -q "PNP Remote" "$T/tui.out"' \
    "interactive: R, Make my identity makes the private and public identity"
cp "$RD/b/Bob.pnp-id.pub" "$RD/d/"
rtui "$RD/d" "$DS" 'Rjj\r\ryes\n\nqq' # Trust..., the first .pnp-id.pub (Bob's), type yes
check '[[ -f "$DS/pnp/identities/$(tr -d " " <"$RD/b/fp").pnp-id.pub" ]] && grep -q "Fingerprint: $(cat "$RD/b/fp")" "$T/tui.out"' \
    "interactive: Trust shows the fingerprint and trusts the identity after yes"
cp "$RD/d/Dana.pnp-id.pub" "$RD/b/" && echo yes | as b -q --trust Dana.pnp-id.pub 2>/dev/null
as b -q --remote-keygen 1 --identity Bob.pnp-id --for Dana.pnp-id.pub 2>/dev/null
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
