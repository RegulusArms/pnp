# PNP Remote's state on a code cylinder (tests/remote/common.sh has the set-up; docs/remote.md "On the code
# cylinder"): with --cylinder PATH or PNP_CYLINDER (the command line) or a cylinder chosen (the interactive mode),
# trusted identities, spent keys and the drop list live in PATH/pnp-remote, new private identities and bundles go
# there, and pnp finds them there; the machine's state folder isn't used. Alice and Bob each carry a cylinder (KA,
# KB), named on the command line; Dana uses the interactive mode with hers (KEYS, where PNP_TEST_MEDIA points).
source "$R/tests/remote/common.sh"
mkdir -p "$RD/cyl/KA" "$RD/cyl/KB" "$RD/media/KEYS" "$RD/d" "$RD/dw"
KA="$RD/cyl/KA" KB="$RD/cyl/KB" KD="$RD/media/KEYS"
: >"$T/no-uuids" && export PNP_TEST_UUIDS="$T/no-uuids" # no real filesystem UUIDs: none is remembered unless a check sets one
ca() { as a --cylinder "$KA" "$@"; }                            # Alice names her cylinder each time
cb() { (cd "$RD/b" && PNP_CYLINDER="$KB" XDG_STATE_HOME="$RD/b/state" "$PNP" "$@"); } # Bob sets PNP_CYLINDER
fpfile() { echo "$(tr -d " " <"$1").pnp-id.pub"; }

# ---- identities and trust
check 'ca --remote-identity Alice >"$RD/a/fp2" 2>"$T/err" && head -1 "$RD/a/fp2" >"$RD/a/fp" &&
       [[ $(head -c 8 "$KA/pnp-remote/me/Alice.pnp-id") == PNPIS003 && $(stat -c %a "$KA/pnp-remote/me/Alice.pnp-id") == 600 ]] &&
       [[ $(stat -c %a "$KA/pnp-remote") == 700 && $(stat -c %a "$KA/pnp-remote/me") == 700 ]] &&
       [[ $(head -c 8 "$RD/a/Alice.pnp-id.pub") == PNPIK003 && ! -e "$RD/a/Alice.pnp-id" && ! -e "$RD/a/state" ]] &&
       grep -q "code cylinder $KA: .*pnp-remote folder" "$T/err"' \
    "--cylinder: --remote-identity puts the private identity in the cylinder's pnp-remote/me (600, folders 700), the public one here; nothing in the machine's state folder"
check 'cb -q --remote-identity Bob >"$RD/b/fp2" && head -1 "$RD/b/fp2" >"$RD/b/fp" && [[ -f "$KB/pnp-remote/me/Bob.pnp-id" && -f "$RD/b/Bob.pnp-id.pub" ]]' \
    "PNP_CYLINDER: the same, with the cylinder from the environment"
cp "$RD/a/Alice.pnp-id.pub" "$RD/b/" && cp "$RD/b/Bob.pnp-id.pub" "$RD/a/"
check 'echo yes | ca -q --trust Bob.pnp-id.pub 2>/dev/null && echo yes | cb -q --trust Alice.pnp-id.pub 2>/dev/null &&
       [[ -f "$KA/pnp-remote/trusted/$(fpfile "$RD/b/fp")" && -f "$KB/pnp-remote/trusted/$(fpfile "$RD/a/fp")" ]] &&
       [[ $(stat -c %a "$KA/pnp-remote/trusted/$(fpfile "$RD/b/fp")") == 600 && ! -e "$RD/a/state" && ! -e "$RD/b/state" ]]' \
    "--trust keeps the trusted identity in the cylinder's pnp-remote/trusted (600), not on the machine"
check '[[ $(ca --fingerprint Alice 2>/dev/null | head -1) == "identity Alice (v3 fingerprint): $(cat "$RD/a/fp")" ]] &&
       ca --export-identity Alice >"$T/out" 2>/dev/null && grep -qx "Name: Alice" "$T/out"' \
    "--fingerprint and --export-identity take a bare name: the cylinder's own identity (pnp-remote/me)"

# ---- bundles and packages
check 'ca -q --remote-keygen 1 --identity Alice --for Bob.pnp-id.pub 2>/dev/null &&
       B1=$(ls "$RD/a"/Alice-for-Bob-*.pnp-bundle) && [[ -f "$KA/pnp-remote/bundles/${B1##*/}.key" && ! -e "$B1.key" ]] &&
       [[ $(stat -c %a "$KA/pnp-remote/bundles/${B1##*/}.key") == 600 ]]' \
    "--remote-keygen with --identity NAME: the private bundle goes to the cylinder's pnp-remote/bundles, the public one here"
check '! as a -q --remote-keygen 1 --identity "$KA/pnp-remote/me/Alice.pnp-id" --for Bob.pnp-id.pub 2>"$T/err" &&
       grep -q "isn.t trusted yet" "$T/err"' \
    "without the cylinder, its trust isn't there: the machine's store is used, and it trusts nobody"
B1=$(ls "$RD/a"/Alice-for-Bob-*.pnp-bundle)
cp "$B1" "$RD/b/" && echo "from Bob, signed with his cylinder's identity" >"$RD/b/msg"
check 'cb -q --to "${B1##*/}" --identity Bob msg 2>/dev/null && [[ $(head -c 8 "$RD/b/msg.pnp") == PNPRE003 ]] &&
       ls "$KB/pnp-remote/spent/"* >/dev/null 2>&1 && ! [[ -e "$RD/b/state" ]] &&
       cb --bundle-info "${B1##*/}" 2>/dev/null | grep -q "used by you: 1" &&
       (cd "$RD/b" && XDG_STATE_HOME="$RD/b/state" "$PNP" --bundle-info "${B1##*/}" 2>/dev/null) | grep -q "used by you: 0"' \
    "--to: the spent record is kept on the cylinder (pnp-remote/spent): --bundle-info sees the key used with it, not without"
cp "$RD/b/msg.pnp" "$RD/a/"
check '! as a -q -d msg.pnp 2>"$T/err" && grep -q "no private bundle" "$T/err" && [[ ! -e "$RD/a/msg" ]] &&
       ca -q -d msg.pnp 2>/dev/null && cmp -s "$RD/a/msg" "$RD/b/msg"' \
    "-d of a remote package with --cylinder finds the private bundle and the sender's trust on the cylinder (without it, neither)"
check '! as a --cylinder "$RD/nowhere" -q --fingerprint Alice.pnp-id.pub 2>"$T/err" && grep -q "is the drive mounted" "$T/err" &&
       ! as a --cylinder "$KA" msg 2>"$T/err" && grep -q "cylinder goes with PNP Remote" "$T/err"' \
    "--cylinder that isn't a folder is refused; --cylinder with a Native command is refused"

# ---- the cylinder moves: the drop list holds paths relative to it
check 'ca -q --remote-drop 3 --identity Alice --days 1 --grace 0 --start "$(date -u -d "-2 days" +%Y-%m-%d)" 2>/dev/null &&
       D1=$(ls "$RD/a"/Alice-drop-*.pnp-drop) && [[ -f "$KA/pnp-remote/bundles/${D1##*/}.key" ]] &&
       [[ $(cat "$KA/pnp-remote/drops") == "pnp-remote/bundles/${D1##*/}.key" ]]' \
    "--remote-drop: the private drop bundle goes to pnp-remote/bundles, and the cylinder's drop list names it relative to the cylinder"
mv "$KA" "$RD/cyl/KA2" && KA="$RD/cyl/KA2"
check 'as a -q --fingerprint Alice.pnp-id.pub >/dev/null 2>"$T/err" && ! grep -q destroyed "$T/err" &&
       ca --fingerprint Alice.pnp-id.pub >/dev/null 2>"$T/err" && grep -q "destroyed 2 drop keys in $KA/pnp-remote/bundles/" "$T/err"' \
    "mounted somewhere else, the cylinder's drop keys whose time is over are destroyed at the first run that names it (not before)"
cp "$RD/a"/Alice-drop-*.pnp-drop "$RD/b/" && echo "a tip" >"$RD/b/tip"
check 'D1=$(ls "$RD/b"/Alice-drop-*.pnp-drop) && cb -q --to "${D1##*/}" --reply 1 tip 2>/dev/null &&
       [[ $(head -c 8 "$KB/pnp-remote/me/tip.pnp.sender.pnp-id") == PNPIS003 && ! -e "$RD/b/tip.pnp.sender.pnp-id" ]] &&
       [[ -f "$KB/pnp-remote/bundles/tip.pnp.reply.pnp-bundle.key" && ! -e "$RD/b/tip.pnp.reply.pnp-bundle.key" ]]' \
    "--to a drop bundle: the new identity kept and the reply bundle's private half go to the sender's cylinder"
cp "$RD/b/tip.pnp" "$RD/a/"
check 'ca -q -d tip.pnp 2>/dev/null && cmp -s "$RD/a/tip" "$RD/b/tip" && [[ -f "$RD/a/tip.reply.pnp-bundle" ]]' \
    "-d of a drop package: the drop key is found on the cylinder"
check 'D1=$(ls "$RD/a"/Alice-drop-*.pnp-drop) && ca -q --drop-notice "${D1##*/}" --identity Alice 2>/dev/null &&
       grep -q "^PNP drop notice" "$RD/a/${D1##*/}.notice"' \
    "--drop-notice finds the private drop bundle on the cylinder (it isn't beside the public one)"
check 'D1=$(ls "$RD/a"/Alice-drop-*.pnp-drop) && ca --retire-drop "${D1##*/}.key" 2>"$T/err" && grep -q "destroyed 1 drop key" "$T/err"' \
    "--retire-drop takes the private drop bundle's bare name: the one on the cylinder"

# ---- a known name on an unknown drive (drives.c, as the interactive mode's list)
printf '%s U-ONE\n' "$(realpath "$KB")" >"$T/uuids"
check 'PNP_TEST_UUIDS="$T/uuids" cb -q --fingerprint Bob.pnp-id.pub >/dev/null 2>"$T/err" && ! grep -q WARNING "$T/err" &&
       grep -qx "U-ONE	KB" "$RD/b/state/pnp/drives" &&
       printf "%s U-TWO\n" "$(realpath "$KB")" >"$T/uuids" &&
       PNP_TEST_UUIDS="$T/uuids" cb -q --fingerprint Bob.pnp-id.pub >/dev/null 2>"$T/err" &&
       grep -q "WARNING: .*NOT the drive called KB" "$T/err" && [[ $(wc -l <"$RD/b/state/pnp/drives") == 1 ]]' \
    "--cylinder remembers the drive by UUID on first use, and warns loudly when a drive with that name has another UUID (not remembered)"

# ---- the interactive mode: the cylinder chosen (KEYS) holds Dana's state
rtui "$RD/d" "$RD/dstate" 'Rj\rDana\r\r\nqq' # R, Make my identity, name, no passphrase, Enter after, back, quit
check '[[ $(head -c 8 "$KD/pnp-remote/me/Dana.pnp-id") == PNPIS003 && -f "$RD/d/Dana.pnp-id.pub" && ! -e "$RD/d/Dana.pnp-id" ]] &&
       ! [[ -e "$RD/dstate/pnp/identities" ]]' \
    "interactive: with a code cylinder, Make my identity puts the private identity in its pnp-remote/me"
cp "$RD/b/Bob.pnp-id.pub" "$RD/dw/"
rtui "$RD/dw" "$RD/dstate" 'Rjj\r\r\r\ryes\n\nqq' # Trust..., from a file, compare by eye, Bob's, type yes
check '[[ -f "$KD/pnp-remote/trusted/$(fpfile "$RD/b/fp")" && ! -e "$RD/dstate/pnp/identities" ]]' \
    "interactive: Trust keeps the trusted identity on the cylinder"
rtui "$RD/dw" "$RD/dstate" 'Rjjjjj\rHello from the cylinder\033\r\rw\rqqq' # Write and sign, Esc, Sign it, Dana's (on the cylinder), w
check 'grep -q "Dana.pnp-id  (on the code cylinder)" "$T/tui.out" && [[ $(head -1 "$RD/dw/message.pnp-rsig.txt") == "-----BEGIN PNP SIGNED MESSAGE-----" ]]' \
    "interactive: the identity picker lists the cylinder's identity, labelled, from a folder that has none"
cp "$RD/d/Dana.pnp-id.pub" "$RD/b/" && echo yes | cb -q --trust Dana.pnp-id.pub 2>/dev/null
cp "$RD/b/Bob.pnp-id.pub" "$RD/d/"
check 'cb -q --remote-keygen 1 --identity Bob --for Dana.pnp-id.pub 2>/dev/null' "(Bob makes a bundle for Dana)"
cp "$RD/b"/Bob-for-Dana-*.pnp-bundle "$RD/dw/" && echo "from Dana's interactive mode" >"$RD/dw/note"
rtui "$RD/dw" "$RD/dstate" 'GR\r\r\r\r\rj\r\nqq' # note (the last entry), R, Send, the bundle, no reply, Dana's identity, size, continue
check '[[ $(head -c 8 "$RD/dw/note.pnp") == PNPRE003 ]] && ls "$KD/pnp-remote/spent/"* >/dev/null 2>&1 && ! [[ -e "$RD/dstate/pnp/remote" ]] &&
       cp "$RD/dw/note.pnp" "$RD/b/" && cb -q -d note.pnp 2>/dev/null && cmp -s "$RD/b/note" "$RD/dw/note"' \
    "interactive: Send signs with the cylinder's identity and keeps the spent record on the cylinder"
check 'as d -q --cylinder "$KD" --remote-keygen 1 --identity Dana --for Bob.pnp-id.pub 2>/dev/null &&
       BD=$(ls "$RD/d"/Dana-for-Bob-*.pnp-bundle) && [[ -f "$KD/pnp-remote/bundles/${BD##*/}.key" ]] && cp "$BD" "$RD/b/" &&
       echo "for Dana" >"$RD/b/back" && cb -q --to "${BD##*/}" --identity Bob back 2>/dev/null' \
    "(Dana makes a bundle for Bob on the command line with her cylinder; Bob sends with it)"
mkdir -p "$RD/dr" && cp "$RD/b/back.pnp" "$RD/dr/"
rtui "$RD/dr" "$RD/dstate" 'G\rj\r\nq' # back.pnp, Enter, continue on the warning
check 'cmp -s "$RD/dr/back" "$RD/b/back" && grep -q "key 1 destroyed" "$T/tui.out"' \
    "interactive: Enter on a remote package finds the private bundle on the cylinder (none in the folder)"
