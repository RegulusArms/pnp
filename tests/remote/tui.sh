# PNP Remote in the interactive mode (tests/remote/common.sh has the set-up; parity with the command line): R for the
# remote screen, Enter on remote files. Dana uses the interactive mode; Bob, on the command line, makes her bundles and
# reads what she sends. Tests drive pnp through script(1) with the keys piped in.
source "$R/tests/remote/common.sh"
people
trust b Alice
mkdir -p "$RD/d" "$RD/media" "$RD/bt"
DS="$RD/dstate"

# ---- identities and trust
rtui "$RD/d" "$DS" 'Rj\rDana\r\r\nqq' # R, Make my identity, name, no passphrase, Enter after, back, quit
check '[[ $(head -c 8 "$RD/d/Dana.pnp-id") == PNPIS003 && -f "$RD/d/Dana.pnp-id.pub" ]] && grep -q "PNP Remote" "$T/tui.out" &&
       grep -q "Remote v3" "$T/tui.out"' \
    "interactive: R, Make my identity makes the private and public identity"
cp "$RD/b/Bob.pnp-id.pub" "$RD/d/"
rtui "$RD/d" "$DS" 'Rjj\r\r\r\ryes\n\nqq' # Trust..., from a file, compare by eye, the first .pnp-id.pub (Bob's), type yes
check '[[ -f "$DS/pnp/identities/$(tr -d " " <"$RD/b/fp").pnp-id.pub" ]] && grep -q "Fingerprint: $(cat "$RD/b/fp")" "$T/tui.out"' \
    "interactive: Trust shows the fingerprint and trusts the identity after yes"
mkdir -p "$RD/x" && cp "$RD/a/Alice.pnp-id.pub" "$RD/x/"
XS="$RD/x/state"
rtui "$RD/x" "$XS" 'Rjj\r\rj\rzoom\r\ryes\n\nqq' # Trust, from a file, type a fingerprint (wrong), Alice's, yes
check '! [[ -f "$XS/pnp/identities/$(tr -d " " <"$RD/a/fp").pnp-id.pub" ]] && grep -q "expect" "$T/tui.out"' \
    "interactive: Trust with a fingerprint from a second source refuses one that isn't a match"
rtui "$RD/x" "$XS" "Rjj\\r\\rj\\r$(cat "$RD/a/words")\\r\\ryes\\n\\nqq"
check '[[ -f "$XS/pnp/identities/$(tr -d " " <"$RD/a/fp").pnp-id.pub" ]] && grep -q "matches the fingerprint you gave" "$T/tui.out"' \
    "interactive: Trust with the fingerprint's words from a second source: compared exactly, then trusted"

# ---- sending and receiving
cp "$RD/d/Dana.pnp-id.pub" "$RD/b/" && trust b Dana
BD=$(bundle Bob Dana 1)
echo "sent from the interactive mode" >"$RD/d/note.txt"
rtui "$RD/d" "$DS" 'GR\r\r\r\r\r\rqq' # note.txt, R, Send, the bundle, no reply, the identity, automatic size, Enter on the warning
check 'grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/tui.out" && grep -q "meet first" "$T/tui.out" &&
       grep -q "No, go back" "$T/tui.out" && [[ ! -e "$RD/d/note.txt.pnp" ]]' \
    "interactive: sending shows the flashing warning screen, and Enter on its default (No, go back) sends nothing"
rtui "$RD/d" "$DS" 'GR\r\r\r\r\rj\r\nqq' # the same, then down to "I understand, continue"
check '[[ $(head -c 8 "$RD/d/note.txt.pnp") == PNPRE003 ]]' \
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
BK=$(bundle Bob Dana 1) && mkdir -p "$RD/bk" && cp "$BK.key" "$RD/bk/"
(cd "$RD/d" && XDG_STATE_HOME="$DS" "$PNP" -q --to "$(basename "$BK")" --identity Dana.pnp-id -o "$RD/bk/note2.txt.pnp" note.txt 2>/dev/null)
PNP_TEST_DESTROY_FAIL=slot rtui "$RD/bk" "$RD/b/state" 'G\rj\r\nq' # the package, Enter, I understand: its key can't be destroyed
check 'cmp -s "$RD/bk/note2.txt" "$RD/d/note.txt" && grep -q "SECURITY WARNING: note2.txt.pnp was decrypted, but key 1" "$T/tui.out" &&
       grep -q "key 1 NOT destroyed" "$T/tui.out"' \
    "interactive: a key that couldn't be destroyed after decrypting gets the same SECURITY WARNING as on the command line"

# several files selected with Space go in one package
BM=$(bundle Bob Dana 1)
mkdir -p "$RD/m" && cp "$BM" "$RD/d/Dana.pnp-id" "$RD/m/"
echo first >"$RD/m/f1" && echo second >"$RD/m/f2"
rtui "$RD/m" "$DS" 'G k R\r\r\r\r\rj\r\nq' # f2 selected, up, f1 selected, R, Send, bundle, no reply, identity, size, continue
check '[[ $(head -c 8 "$RD/m/f1+1.pnp") == PNPRE003 ]] && cp "$RD/m/f1+1.pnp" "$RD/b/" && as b -q -d f1+1.pnp 2>/dev/null &&
       cmp -s "$RD/b/f1+1/f1" "$RD/m/f1" && cmp -s "$RD/b/f1+1/f2" "$RD/m/f2"' \
    "interactive: files selected with Space, then R, Send: one package holding them all"

# ---- signatures: write a message and sign it, copy (OSC 52) and save; share the identity as text; paste a signed
# message to check it, or an identity to trust it; sign a file; Enter on a signature checks it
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
    (cd "$1" && TERM=xterm XDG_STATE_HOME="$2" PNP_TEST_MEDIA="$RD/media" timeout "$GUARD" script -fqec "$PNP" \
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

# ---- drop bundles: make one (R, Make a drop bundle), send with it as a new identity, read it (Enter), retire its
# keys (R, Retire drop keys); and a drop notice for Bob's
mkdir -p "$RD/dd" "$RD/src" && cp "$RD/d/Dana.pnp-id" "$RD/dd/"
# (Backspace as Ctrl-H: keys typed ahead pass the kernel's line editing first, where DEL is the erase character)
rtui "$RD/dd" "$DS" 'Rjjjjjjjj\r\r\010\0101\r\r\r\r\r\nqq' # R, Make a drop bundle, identity, 1 key, defaults, no lock
DD=$(ls "$RD/dd"/Dana-drop-*.pnp-drop 2>/dev/null)
check '[[ -n "$DD" && $(head -c 8 "$DD") == PNPRD003 && $(head -c 8 "$DD.key") == PNPRK003 ]] && grep -q "Make a drop bundle" "$T/tui.out" &&
       as d --bundle-info "$DD" | grep -q "keys: 1, 7 days each"' \
    "interactive: R, Make a drop bundle makes the public and private drop bundle"
cp "$RD/d/Dana.pnp-id.pub" "$DD" "$RD/src/" && echo yes | XDG_STATE_HOME="$RD/srcstate" "$PNP" -q --trust "$RD/src/Dana.pnp-id.pub" 2>/dev/null
echo "an interactive tip" >"$RD/src/tip.txt"
rtui "$RD/src" "$RD/srcstate" 'GR\r\r\r\r\rj\r\nqq' # tip.txt, R, Send, the drop bundle, new identity kept, no reply, size, continue
check '[[ $(head -c 8 "$RD/src/tip.txt.pnp") == PNPRE003 && -f "$RD/src/tip.txt.pnp.sender.pnp-id" ]]' \
    "interactive: Send with a drop bundle, as a new identity kept beside the package"
cp "$RD/src/tip.txt.pnp" "$RD/dd/"
rtui "$RD/dd" "$DS" 'G\rj\r\nq' # tip.txt.pnp, Enter, continue on the warning
check 'cmp -s "$RD/dd/tip.txt" "$RD/src/tip.txt" && grep -q "named \"anonymous\"" "$T/tui.out" && [[ -f "$RD/dd/tip.txt.from.pnp-id.pub" ]]' \
    "interactive: Enter on a drop package decrypts it with the private drop bundle in the folder"
rtui "$RD/dd" "$DS" 'Rjjjjjjjjj\r\r\rj\r\nqq' # R, Retire drop keys, the bundle, every key, yes
check 'as d --bundle-info "$DD.key" | grep -q "live: 0, destroyed or retired: 1"' \
    "interactive: R, Retire drop keys destroys them"
mkdir -p "$RD/t" && as b -q --remote-drop 1 --identity Bob.pnp-id -o "$RD/t" 2>/dev/null && cp "$RD/b/Bob.pnp-id" "$RD/t/"
rtui "$RD/t" "$RD/t/state" 'Rjjjjjjjjjj\r\r\r\nqq' # R, Make a drop notice, the drop bundle, the identity
check 'ls "$RD/t"/*.pnp-drop.notice >/dev/null 2>&1 && grep -qx "PNP drop notice" "$RD/t"/*.pnp-drop.notice' \
    "interactive: Make a drop notice signs a notice for the drop bundle"

# ---- names with control characters shown as ?; retired Remote v1 and v2 files shown as such
mkdir -p "$RD/eve" "$RD/te"
as eve -q --remote-identity Eve >/dev/null 2>&1
for f in Eve.pnp-id Eve.pnp-id.pub; do
    printf '\011E\033[8m\rvil' | dd of="$RD/eve/$f" bs=1 seek=12 conv=notrunc 2>/dev/null
done
cp "$RD/b/Bob.pnp-id.pub" "$RD/eve/" && trust eve Bob &&
    as eve -q --remote-keygen 1 --identity Eve.pnp-id --for Bob.pnp-id.pub -o "$RD/eve" 2>/dev/null &&
    cp "$RD/eve/Eve.pnp-id.pub" "$RD/eve"/E_*-for-Bob-*.pnp-bundle "$RD/te/"
EVIL='E?[8m?vil'
rawname() { grep -qaF "E$(printf '\033[8m')" "$1"; } # the name's raw bytes on the screen
rtui "$RD/te" "$DS" 'G\r\r\nq' # Eve.pnp-id.pub (the last entry), Enter, Show its fingerprint
check 'grep -qF "identity $EVIL (v3 fingerprint)" "$T/tui.out" && ! rawname "$T/tui.out"' \
    "interactive: an identity's fingerprint shows a name with control characters as ?"
rtui "$RD/te" "$DS" 'Gk\r\nq' # the bundle above it, Enter: its details
check 'grep -qF "owner: $EVIL" "$T/tui.out" && ! rawname "$T/tui.out"' \
    "interactive: a bundle's details show its owner's name with control characters as ?"
# a received package saved under a name carrying a terminal control sequence (OSC 0 sets the window title): the line
# printed off the full screen before decrypting shows it with ?, and the sequence's bytes never reach the terminal
trust a Bob && BE=$(bundle Bob Alice 1) && echo "to Bob" >"$RD/a/zzz.txt" && as a -q --to "$BE" --identity Alice.pnp-id zzz.txt
EVPKG="zzz$(printf '\033]0;PWNED\a').pnp"
mkdir -p "$RD/tp" && cp "$RD/a/zzz.txt.pnp" "$RD/tp/$EVPKG" && cp "$BE.key" "$RD/tp/"
rtui "$RD/tp" "$RD/b/state" 'G\rj\r\nq' # the package (the last entry), Enter, I understand, continue
check 'grep -aqF "pnp: decrypting zzz?]0;PWNED?.pnp" "$T/tui.out" && ! grep -aqF "$(printf "\033]0;")" "$T/tui.out" &&
       cmp -s "$RD/tp/${EVPKG%.pnp}" "$RD/a/zzz.txt"' \
    "interactive: decrypting a package with control characters in its name shows them as ? off the full screen"
v1_files "$RD/v1" && mkdir -p "$RD/old" && cp "$RD/v1/old.pnp" "$RD/old/"
rtui "$RD/old" "$DS" 'G\rq' # old.pnp, Enter
check 'grep -q "Remote (retired)" "$T/tui.out" && grep -q "Remote v1 was retired; pnp 0.1.1-alpha.12 and earlier read it" "$T/tui.out" &&
       ! grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/tui.out"' \
    "interactive: a Remote v1 file is listed as retired, and Enter on it says so (nothing is opened)"
v2_files "$RD/v2" && mkdir -p "$RD/old2" && cp "$RD/v2/v2.pnp" "$RD/old2/"
rtui "$RD/old2" "$DS" 'G\rq' # v2.pnp, Enter
check 'grep -q "Remote (retired)" "$T/tui.out" && grep -q "Remote v2 was retired; pnp 0.1.1-alpha.16 and earlier read it" "$T/tui.out" &&
       ! grep -q "WARNING: COMPUTATIONAL SECURITY MODE" "$T/tui.out"' \
    "interactive: a Remote v2 file is listed as retired, and Enter on it names the last pnp that reads it"
