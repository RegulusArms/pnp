# PNP Remote, drop bundles (tests/remote/common.sh has the set-up; docs/remote.md "Drop bundles"): anyone who
# trusts the owner can send, without saying who they are. Bob publishes a drop bundle; Carol sends anonymously (a new
# identity), Alice signs with her own and asks for replies. Both use the same key (the week's); Bob reads both, and the
# key stays until its time is over. Then the days, retiring keys early, and drop notices.
source "$R/tests/remote/common.sh"
people
trust a Bob && trust c Bob && trust b Alice

check '! as b -q --remote-drop 2 2>"$T/err" && grep -q "needs --identity" "$T/err"' "--remote-drop needs the owner's identity"
check 'as b --remote-drop 2 --identity Bob.pnp-id 2>"$T/err" && DB=$(ls "$RD/b"/Bob-drop-$NOW-*.pnp-drop) &&
       [[ $(head -c 8 "$DB") == PNPRD003 && $(head -c 8 "$DB.key") == PNPRK003 && $(stat -c %a "$DB.key") == 600 ]] &&
       [[ $(size_of "$DB") == $((BHDR + 2 * SET + SIG)) && $(size_of "$DB.key") == $((96 + 2 + 2 * SLOT)) ]] &&
       grep -q "no forward secrecy within a key.s lifetime" "$T/err" && grep -qxF "$DB.key" "$RD/b/state/pnp/drops"' \
    "--remote-drop 2: a public drop bundle (PNPRD003) and a private one (PNPRK003, 600), recorded for expiry, with the reuse note"
DB=$(ls "$RD/b"/Bob-drop-*.pnp-drop) && DBN=$(basename "$DB")
cp "$DB" "$RD/a/" && cp "$DB" "$RD/c/"
check 'as c --bundle-info "$DBN" >"$T/out" && grep -q "public drop bundle" "$T/out" && grep -q "owner: Bob" "$T/out" &&
       grep -q "owner.s fingerprint (v3): $(cat "$RD/b/fp")" "$T/out" && grep -q "keys: 2, 7 days each" "$T/out" &&
       grep -q "today: key 1 ($NOW to $(date -u -d "+6 days" +%Y-%m-%d))" "$T/out" &&
       as b --bundle-info "$DB.key" | grep -q "live: 2, destroyed or retired: 0"' \
    "--bundle-info on a drop bundle: owner, fingerprint, keys, today's key; the owner's view counts live keys"
echo "from someone Bob doesn't know" >"$RD/c/tip" && echo "from Alice, who wants an answer" >"$RD/a/tip2"
check 'as c --to "$DBN" tip 2>"$T/err" && grep -q "drop key 1 of 2" "$T/err" && grep -q "signing as anonymous" "$T/err" &&
       grep -q "no drop notice beside the bundle" "$T/err" &&
       [[ $(head -c 8 "$RD/c/tip.pnp") == PNPRE003 && $(size_of "$RD/c/tip.pnp") == $(((1 << 20) + ENV)) ]] &&
       [[ $(head -c 8 "$RD/c/tip.pnp.sender.pnp-id") == PNPIS003 && $(stat -c %a "$RD/c/tip.pnp.sender.pnp-id") == 600 ]] &&
       ! grep -qa anonymous "$RD/c/tip.pnp"' \
    "--to a drop bundle without --identity: the same package layout and size, signed by a new identity kept beside it (600), its name not in the clear; no notice is noted"
check 'as a -q --to "$DBN" --identity Alice.pnp-id --reply 1 tip2 2>/dev/null &&
       [[ $(head -c 8 "$RD/a/tip2.pnp") == PNPRE003 && $(size_of "$RD/a/tip2.pnp") == $(((2 << 20) + ENV)) ]] &&
       [[ $(head -c 8 "$RD/a/tip2.pnp.reply.pnp-bundle.key") == PNPRS003 && ! -e "$RD/a/tip2.pnp.reply.pnp-bundle" ]] &&
       [[ ! -e "$RD/a/tip2.pnp.sender.pnp-id" ]] && ! grep -qa Alice "$RD/a/tip2.pnp"' \
    "--to a drop bundle with --identity and --reply 1: the reply bundle inside (its private half kept), Alice's name not in the clear"
check '! as c -q --to "$DBN" --identity Carol.pnp-id --forget-identity tip 2>"$T/err" && grep -q "forget-identity is for" "$T/err"' \
    "--forget-identity is for a new identity, not one given with --identity"
check 'as c -q --to "$DBN" --forget-identity -o tip3.pnp tip 2>/dev/null && [[ -f "$RD/c/tip3.pnp" && ! -e "$RD/c/tip3.pnp.sender.pnp-id" ]]' \
    "--forget-identity: the new identity isn't kept"
cp "$RD/c/tip.pnp" "$RD/a/tip2.pnp" "$RD/b/"
check 'as b --verify tip.pnp 2>"$T/err" && grep -q "checks out" "$T/err" && [[ ! -e "$RD/b/tip" && ! -e "$RD/b/tip.from.pnp-id.pub" ]]' \
    "--verify on a drop package checks it and writes nothing"
check 'as b -d tip.pnp 2>"$T/err" && cmp -s "$RD/b/tip" "$RD/c/tip" &&
       grep -q "signed by an identity you don.t trust, named \"anonymous\"" "$T/err" && grep -q "in words: " "$T/err" &&
       grep -q "$(as c --fingerprint tip.pnp.sender.pnp-id | head -1 | sed "s/.*: //")" "$T/err" &&
       [[ $(head -c 8 "$RD/b/tip.from.pnp-id.pub") == PNPIK003 ]] &&
       [[ $(as b --fingerprint tip.from.pnp-id.pub | head -1 | sed "s/.*: //") == $(as c --fingerprint tip.pnp.sender.pnp-id | head -1 | sed "s/.*: //") ]] &&
       as b --bundle-info "$DB.key" | grep -q "live: 2"' \
    "-d on a drop package: decrypted, the signer shown as an untrusted identity (hex and words), its public identity written; the key stays"
check 'as b -d tip2.pnp 2>"$T/err" && cmp -s "$RD/b/tip2" "$RD/a/tip2" && grep -q "signed by Alice, a trusted identity" "$T/err" &&
       [[ $(head -c 8 "$RD/b/tip2.reply.pnp-bundle") == PNPRB003 ]] && as b --bundle-info tip2.reply.pnp-bundle | grep -q "owner: Alice"' \
    "a second sender, the same drop key: decrypted too; a trusted signer is named, and the reply bundle written"
echo "Thanks, Alice" >"$RD/b/answer"
check 'as b -q --to tip2.reply.pnp-bundle --identity Bob.pnp-id answer 2>/dev/null && cp "$RD/b/answer.pnp" "$RD/a/" &&
       as a -q -d -k tip2.pnp.reply.pnp-bundle.key answer.pnp 2>/dev/null && cmp -s "$RD/a/answer" "$RD/b/answer"' \
    "the reply bundle works: Bob answers, Alice reads it with the private half she kept"
cp "$RD/b/tip.pnp" "$RD/b/badtip.pnp"
flip_byte "$RD/b/badtip.pnp" $((ENV + 3000))
check '! as b -q -d badtip.pnp 2>"$T/err" && grep -q "integrity check failed" "$T/err" && [[ ! -e "$RD/b/badtip" ]] &&
       [[ ! -e "$RD/b/badtip.from.pnp-id.pub" ]]' \
    "a changed byte in a drop package fails the integrity check: nothing written"
check 'PNP_TEST_WRONG_SIGNER=1 as c -q --forget-identity --to "$DBN" -o forged.pnp tip 2>/dev/null && cp "$RD/c/forged.pnp" "$RD/b/" &&
       ! as b -q -d forged.pnp 2>"$T/err" && grep -q "signature in its sealed header doesn.t match the sender it names" "$T/err" &&
       [[ ! -e "$RD/b/forged" && ! -e "$RD/b/forged.from.pnp-id.pub" ]]' \
    "a drop package whose sealed signature isn't the named sender's is refused: nothing written"
BA=$(bundle Bob Alice 1)
check 'mkdir -p "$RD/b/other" && ! as b -q -d -o other/x -k "$BA.key" tip.pnp 2>"$T/err" && grep -q "no private bundle for tip.pnp" "$T/err"' \
    "a drop package doesn't open with a paired bundle's key"

# ---- the days: today's key, the next week's, after the last; a key destroyed when its time is over (days + grace)
check 'PNP_TEST_NOW=$(date -u -d "+7 days" +%Y-%m-%d) as c --to "$DBN" -o wk2.pnp tip 2>"$T/err" &&
       grep -q "drop key 2 of 2" "$T/err" && cp "$RD/c/wk2.pnp" "$RD/b/"' "a week later, senders use the drop bundle's second key"
check '! PNP_TEST_NOW=$(date -u -d "+14 days" +%Y-%m-%d) as c -q --to "$DBN" -o late.pnp tip 2>"$T/err" &&
       grep -q "last key ended on $(date -u -d "+13 days" +%Y-%m-%d)" "$T/err" && [[ ! -e "$RD/c/late.pnp" ]]' \
    "after the last key's days, the drop bundle is refused"
check 'as b --remote-drop 1 --identity Bob.pnp-id --start $(date -u -d "+30 days" +%Y-%m-%d) -o "$RD/b" 2>"$T/made" &&
       grep -q "making 1 drop key (" "$T/made" && grep -q "1 key of 7 days each" "$T/made" && ! grep -q "1 keys" "$T/made" &&
       DF=$(ls -t "$RD/b"/Bob-drop-*.pnp-drop | head -1) && cp "$DF" "$RD/c/" &&
       ! as c -q --to "$(basename "$DF")" -o early.pnp tip 2>"$T/err" && grep -q "can.t be used yet" "$T/err"' \
    "--start: a drop bundle can't be used before its first key's day (and one key is called 1 key, not 1 keys)"
check '! as b -q --remote-drop 2 --identity Bob.pnp-id --start $(date -u -d "-40 days" +%Y-%m-%d) 2>"$T/err" &&
       grep -q "every key.s time would already be over" "$T/err"' \
    "--start so far back that every key's time is over is refused (before any key is made)"
check 'PNP_TEST_NOW=$(date -u -d "+13 days" +%Y-%m-%d) as b --bundle-info "$DB.key" 2>"$T/err" | grep -q "live: 2" &&
       PNP_TEST_NOW=$(date -u -d "+14 days" +%Y-%m-%d) as b --bundle-info "$DB.key" 2>"$T/err" >"$T/out" &&
       grep -q "destroyed 1 drop key in $DB.key" "$T/err" && grep -q "live: 1, destroyed or retired: 1" "$T/out" &&
       [[ $(od -An -v -tx1 -j $((96 + 2)) -N $SLOT "$DB.key" | tr -d " \n" | tr -d 0) == "" ]]' \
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

# ---- drop notices: a signed statement of the owner's current drop bundle and its retired keys, read by --to
check 'as b -q --remote-drop 2 --identity Bob.pnp-id -o "$RD/b" 2>/dev/null && DN=$(ls -t "$RD/b"/Bob-drop-*.pnp-drop | head -1) &&
       as b -q --drop-notice "$(basename "$DN")" --identity Bob.pnp-id 2>/dev/null && N="$DN.notice" &&
       [[ $(head -1 "$N") == "-----BEGIN PNP SIGNED MESSAGE-----" ]] && grep -qx "PNP drop notice" "$N" &&
       grep -qx "Retired early: none" "$N" && grep -q "^SHA3-256: [0-9a-f]\{64\}$" "$N" &&
       grep -qx "Drop bundle: $(od -An -tx1 -j 8 -N 16 "$DN" | tr -d " \n")" "$N" && grep -qx "Fingerprint: $(cat "$RD/b/fp")" "$N"' \
    "--drop-notice: a signed notice naming the drop bundle (ID, SHA3-256) and its retired keys"
DN=$(ls -t "$RD/b"/Bob-drop-*.pnp-drop | head -1) && DNN=$(basename "$DN")
cp "$DN" "$DN.notice" "$RD/a/" && echo "a message" >"$RD/a/msg"
check 'as a --to "$DNN" -o n1.pnp msg 2>"$T/err" && grep -q "drop notice of $NOW, signed by Bob" "$T/err"' \
    "--to finds the notice beside the drop bundle and checks it"
check 'as b -q --retire-drop "$DN.key" --keys 1 2>/dev/null && as b -q --drop-notice "$DNN" --identity Bob.pnp-id -f 2>/dev/null &&
       grep -qx "Retired early: 1" "$DN.notice" && cp "$DN.notice" "$RD/a/" &&
       ! as a -q --to "$DNN" -o n2.pnp msg 2>"$T/err" && grep -q "says today.s key, key 1, was retired" "$T/err" && [[ ! -e "$RD/a/n2.pnp" ]]' \
    "a notice listing today's key as retired: --to refuses the bundle"
check 'sed "s/^Retired early: 1/Retired early: none/" "$RD/a/$DNN.notice" >"$RD/a/edited.notice" &&
       ! as a -q --to "$DNN" --notice edited.notice -o n3.pnp msg 2>"$T/err" && grep -q "was changed" "$T/err" && [[ ! -e "$RD/a/n3.pnp" ]]' \
    "an edited notice is refused (its signature)"
check 'as b -q --remote-drop 1 --identity Bob.pnp-id -o "$RD/b" 2>/dev/null && D2=$(ls -t "$RD/b"/Bob-drop-*.pnp-drop | head -1) &&
       as b -q --drop-notice "$(basename "$D2")" --identity Bob.pnp-id 2>/dev/null && cp "$D2" "$RD/a/" &&
       ! as a -q --to "$DNN" --notice "$D2.notice" -o n4.pnp msg 2>"$T/err" && grep -q "about a different drop bundle" "$T/err"' \
    "a notice for another drop bundle is refused: the bundle isn't the owner's current one"
