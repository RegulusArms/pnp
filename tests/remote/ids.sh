# PNP Remote, identities (tests/remote/common.sh has the set-up): making them, fingerprints in hex and words, trust,
# --expect, the same-name warning, identities as text, names with control characters, and Remote v1's and v2's files
# (retired in 0.1.1-alpha.13 and 0.1.1-alpha.17) refused with the reason. Mallory picks the name "Alice".
source "$R/tests/remote/common.sh"

check 'people && [[ $(head -c 8 "$RD/a/Alice.pnp-id") == PNPIS003 && $(head -c 8 "$RD/a/Alice.pnp-id.pub") == PNPIK003 ]] &&
       [[ $(stat -c %a "$RD/a/Alice.pnp-id") == 600 && $(stat -c %a "$RD/a/Alice.pnp-id.pub") == 644 ]] &&
       [[ $(size_of "$RD/a/Alice.pnp-id") == 285 && $(size_of "$RD/a/Alice.pnp-id.pub") == 2782 ]] &&
       grep -q "identity key from" "$RD/a/made" &&
       grep -Eq "^([0-9a-f]{4} ){31}[0-9a-f]{4}$" "$RD/a/fp" && [[ $(wc -w <"$RD/a/words") == 40 ]]' \
    "--remote-identity: a private identity (PNPIS003, 285 bytes, 600) and a public one (PNPIK003, 2782, 644); a 512-bit fingerprint in 32 groups and 40 words"
check '[[ $(as a --fingerprint Alice.pnp-id.pub) == "identity Alice (v3 fingerprint): $(cat "$RD/a/fp")"$'"'"'\n'"'"'"in words: $(cat "$RD/a/words")" ]] &&
       [[ $(as a --fingerprint Alice.pnp-id | head -1) == "identity Alice (v3 fingerprint): $(cat "$RD/a/fp")" ]] &&
       [[ $(as a --fingerprint Alice.pnp-id | tail -1) == "in words: $(cat "$RD/a/words")" ]]' \
    "--fingerprint: the same fingerprint, in hex and in words, from the public and the private identity"
check 'as a --fingerprint --card Alice.pnp-id.pub >"$T/out" && [[ $(sed -n 1p "$T/out") == "PNP Remote identity: Alice" ]] &&
       [[ $(sed -n 2p "$T/out") == "Fingerprint (v3):" ]] && [[ $(sed -n 3,6p "$T/out" | tr -d " \n") == $(tr -d " \n" <"$RD/a/fp") ]] &&
       [[ $(sed -n 3p "$T/out" | wc -w) == 8 ]] &&
       [[ $(sed -n 7p "$T/out") == "In words:" ]] && [[ $(sed -n 8,17p "$T/out" | tr -s " \n" " " | sed "s/^ //; s/ $//") == $(cat "$RD/a/words") ]] &&
       [[ $(sed -n 8p "$T/out" | wc -w) == 4 && $(wc -l <"$T/out") == 17 ]]' \
    "--fingerprint --card: the block an owner publishes (hex eight groups a line, words four to a line)"
check '! as a -q --remote-identity Alice 2>/dev/null' "--remote-identity doesn't replace an identity (without -f)"

# ---- identities as text
check 'as a --export-identity Alice.pnp-id.pub >"$RD/a/alice.txt" 2>/dev/null &&
       [[ $(head -1 "$RD/a/alice.txt") == "-----BEGIN PNP PUBLIC IDENTITY-----" ]] && grep -qx "Name: Alice" "$RD/a/alice.txt" &&
       grep -qx "Identity: PNP Remote v3, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + ML-DSA-87 + ECDSA-P384)" "$RD/a/alice.txt" &&
       grep -qx "Fingerprint: $(cat "$RD/a/fp")" "$RD/a/alice.txt" && grep -qx "Words: $(cat "$RD/a/words")" "$RD/a/alice.txt" &&
       [[ $(wc -c <"$RD/a/alice.txt") -lt 4600 ]] &&
       [[ $(as a --fingerprint alice.txt | head -1) == "identity Alice (v3 fingerprint): $(cat "$RD/a/fp")" ]] &&
       cmp -s "$RD/a/alice.txt" <(as a --export-identity Alice.pnp-id 2>/dev/null)' \
    "--export-identity: a few lines of text (algorithm, name, fingerprint, words; the same from the private half); --fingerprint reads it"
cp "$RD/a/alice.txt" "$RD/c/"
check 'sed "s/^Name: Alice/Name: Bob/" "$RD/c/alice.txt" >"$RD/c/fake.txt" && ! echo yes | as c --trust fake.txt 2>"$T/err" &&
       grep -q "readable lines" "$T/err" &&
       sed "s/^Words: [a-z]*/Words: zoom/" "$RD/c/alice.txt" >"$RD/c/fake2.txt" && ! echo yes | as c --trust fake2.txt 2>"$T/err" &&
       grep -q "readable lines" "$T/err"' \
    "an identity's text with a changed Name or Words line is refused"
check '{ cat "$RD/c/alice.txt"; echo yes; } | as c --trust - 2>"$T/err" && grep -q "Fingerprint: $(cat "$RD/a/fp")" "$T/err" &&
       [[ -f "$RD/c/state/pnp/identities/$(tr -d " " <"$RD/a/fp").pnp-id.pub" ]]' \
    "--trust - takes a pasted identity, then the typed yes"

# ---- trust
mkdir -p "$RD/m" && as m -q --remote-identity Alice >"$RD/m/fp2" && tail -1 "$RD/m/fp2" >"$RD/m/words" &&
    cp "$RD/m/Alice.pnp-id.pub" "$RD/b/mallory.pnp-id.pub"
check '! echo no | as b --trust Alice.pnp-id.pub 2>"$T/err" && grep -q "not trusted" "$T/err" &&
       [[ -z $(ls "$RD/b/state/pnp/identities" 2>/dev/null) ]]' \
    "--trust: anything but yes trusts nothing"
check '! echo yes | as b --trust "$RD/a/Alice.pnp-id" 2>"$T/err" && grep -q "private identity" "$T/err"' \
    "--trust refuses a private identity"
check '! echo yes | as b --trust Alice.pnp-id.pub --expect "$(awk "{c = substr(\$0, 1, 1); print (c == \"0\" ? \"1\" : \"0\") substr(\$0, 2)}" "$RD/a/fp")" 2>"$T/err" &&
       grep -q "doesn.t match" "$T/err" && [[ -z $(ls "$RD/b/state/pnp/identities" 2>/dev/null) ]] &&
       ! echo yes | as b --trust Alice.pnp-id.pub --expect "$(cat "$RD/a/fp")" --expect "$(cat "$RD/m/words")" 2>"$T/err" &&
       grep -q "(2 of 2) doesn.t match" "$T/err"' \
    "--expect: one different fingerprint (or one of several) refuses before asking, and trusts nothing"
check '! echo yes | as b --trust Alice.pnp-id.pub --expect "abacus zoom" 2>"$T/err" && grep -q "40 words" "$T/err"' \
    "--expect: something that isn't a fingerprint is refused"
check 'echo yes | as b --trust Alice.pnp-id.pub --expect "$(tr a-z A-Z <"$RD/a/words")" --expect "$(cat "$RD/a/fp")" 2>"$T/err" &&
       grep -q "matches the fingerprints you gave with --expect, exactly" "$T/err" && grep -q "$(cat "$RD/a/fp")" "$T/err" &&
       [[ -f "$RD/b/state/pnp/identities/$(tr -d " " <"$RD/a/fp").pnp-id.pub" ]] &&
       [[ $(stat -c %a "$RD/b/state/pnp/identities") == 700 && $(stat -c %a "$RD/b/state/pnp") == 700 ]]' \
    "--trust with --expect in words (any case) and hex: both match, then yes keeps it under its fingerprint (folders 700)"
check '! echo no | as b --trust mallory.pnp-id.pub 2>"$T/err" && grep -q "WARNING: this identity is named \"Alice\", like an identity you already trust" "$T/err" &&
       grep -q "the one you trust: $(cat "$RD/a/fp")" "$T/err"' \
    "a second identity named like a trusted one gets a loud warning before the yes"

# ---- names: control characters refused in a new name, and shown as "?" wherever a name from a file is printed. Eve's
# name is patched into her identity files (a public identity isn't signed; older pnp, or another program, could
# have made such a name): "E", ESC [ 8 m (conceal), CR, "vil"
mkdir -p "$RD/e"
check '! as e --remote-identity "$(printf "Bad\033[8mName")" 2>"$T/err" && grep -q "control characters" "$T/err" &&
       ! as e --remote-identity "$(printf "Car\rriage")" 2>/dev/null && ! as e --remote-identity "$(printf "C1 \302\233")" 2>/dev/null &&
       ! as e --remote-identity "$(printf "raw \233")" 2>/dev/null && [[ -z $(ls "$RD/e") ]] &&
       as e -q --remote-identity "Ève Zoë" >/dev/null 2>&1' \
    "--remote-identity refuses a name with control characters (C0, C1, a stray byte), and takes UTF-8 text"
as e -q --remote-identity Eve >/dev/null 2>&1
for f in Eve.pnp-id Eve.pnp-id.pub; do
    printf '\011E\033[8m\rvil' | dd of="$RD/e/$f" bs=1 seek=12 conv=notrunc 2>/dev/null
done
EVIL='E?[8m?vil'
noraw() { ! grep -qaF "$(printf '\033[8m')" "$1" && ! grep -qa "$(printf '\r')" "$1"; } # no ESC [ 8 m, no CR
check 'as e --fingerprint Eve.pnp-id.pub >"$T/out" 2>&1 && grep -qF "identity $EVIL (v3 fingerprint)" "$T/out" && noraw "$T/out" &&
       as e --fingerprint --card Eve.pnp-id.pub >"$T/out" 2>&1 && grep -qF "identity: $EVIL" "$T/out" && noraw "$T/out" &&
       as e --export-identity Eve.pnp-id.pub >"$T/out" 2>&1 && noraw "$T/out"' \
    "--fingerprint (and --card, --export-identity): a name with control characters is shown with them as ?"
cp "$RD/e/Eve.pnp-id.pub" "$RD/b/" && cp "$RD/b/Bob.pnp-id.pub" "$RD/e/" && trust e Bob
check 'echo yes | as b --trust Eve.pnp-id.pub >"$T/out" 2>&1 && noraw "$T/out" &&
       as e -q --remote-keygen 1 --identity Eve.pnp-id --for Bob.pnp-id.pub -o "$RD/e" 2>/dev/null &&
       as b -q --remote-keygen 1 --identity Bob.pnp-id --for Eve.pnp-id.pub -o "$RD/b" 2>/dev/null &&
       EB=$(ls "$RD/e"/E_*-for-Bob-*.pnp-bundle) && BE=$(ls "$RD/b"/Bob-for-E_*-*.pnp-bundle) &&
       as b --bundle-info "$EB" >"$T/out" 2>&1 && grep -qF "owner: $EVIL" "$T/out" && noraw "$T/out" &&
       as b --bundle-info "$BE" >"$T/out" 2>&1 && grep -qF "for: $EVIL" "$T/out" && noraw "$T/out" &&
       as b --bundle-info "$BE.key" >"$T/out" 2>&1 && grep -qF "for: $EVIL" "$T/out" && noraw "$T/out"' \
    "--trust and --bundle-info: a name with control characters (owner, for:) is shown with them as ?"

# ---- Remote v1, retired: every v1 file is refused with the reason, and so are the v1 options
v1_files "$RD/old"
echo hi >"$RD/old/msg"
check '! as old --fingerprint old.pnp-id.pub 2>"$T/err" && retired "a Remote v1 public identity" &&
       ! as old --fingerprint old.pnp-id 2>"$T/err" && retired "a Remote v1 private identity" &&
       ! echo yes | as old --trust old.pnp-id.pub 2>"$T/err" && retired "a Remote v1 public identity" &&
       ! echo yes | as old --trust old.pnp-id-upgrade 2>"$T/err" && retired "an identity upgrade statement (from a Remote v1 identity)" &&
       [[ -z $(ls "$RD/old/state/pnp/identities" 2>/dev/null) ]]' \
    "a Remote v1 identity or upgrade statement is refused, saying v1 was retired and which pnp still reads it"
check '! { cat "$RD/old/old.txt"; echo yes; } | as old --trust - 2>"$T/err" && grep -q "Remote v1 text, refused" "$T/err"' \
    "a Remote v1 identity as text is refused (its first readable line names v1's algorithm)"
check '! as old --bundle-info old.pnp-bundle 2>"$T/err" && retired "a Remote v1 key bundle" &&
       ! as old --bundle-info old.pnp-bundle.key 2>"$T/err" && retired "a Remote v1 private bundle" &&
       ! as old -q --to old.pnp-drop msg 2>"$T/err" && retired "a Remote v1 drop bundle"' \
    "a Remote v1 bundle, private bundle or drop bundle is refused"
check '! as old -q -d old.pnp 2>"$T/err" && retired "a Remote v1 package" && [[ ! -e "$RD/old/old" ]] &&
       ! as old -q -d oldd.pnp 2>"$T/err" && retired "a Remote v1 drop package" &&
       ! as old -q --remote-verify old.pnp-rsig 2>"$T/err" && retired "a Remote v1 signature"' \
    "a Remote v1 package, drop package or signature is refused"
check '! as a -q --remote-format 1 --remote-identity Old 2>"$T/err" && grep -q "remote-format was retired with Remote v1" "$T/err" &&
       [[ ! -e "$RD/a/Old.pnp-id" ]] && ! as a -q --upgrade-identity Alice.pnp-id 2>"$T/err" &&
       grep -q "upgrade-identity was retired with Remote v1" "$T/err" && [[ $(head -c 8 "$RD/a/Alice.pnp-id") == PNPIS003 ]]' \
    "--remote-format and --upgrade-identity are refused, naming the retirement; nothing is made or changed"

# ---- Remote v2, retired: every v2 file is refused with the reason
v2_files "$RD/old2"
echo hi >"$RD/old2/msg"
check '! as old2 --fingerprint v2.pnp-id.pub 2>"$T/err" && retired2 "a Remote v2 public identity" &&
       ! as old2 --fingerprint v2.pnp-id 2>"$T/err" && retired2 "a Remote v2 private identity" &&
       ! echo yes | as old2 --trust v2.pnp-id.pub 2>"$T/err" && retired2 "a Remote v2 public identity" &&
       [[ -z $(ls "$RD/old2/state/pnp/identities" 2>/dev/null) ]]' \
    "a Remote v2 identity is refused, saying v2 was retired and which pnp still reads it"
check '! { cat "$RD/old2/v2.txt"; echo yes; } | as old2 --trust - 2>"$T/err" && grep -q "Remote v2 text, refused: Remote v2 was retired" "$T/err"' \
    "a Remote v2 identity as text is refused (its first readable line names v2's algorithms)"
check '! as old2 --bundle-info v2.pnp-bundle 2>"$T/err" && retired2 "a Remote v2 key bundle" &&
       ! as old2 --bundle-info v2.pnp-bundle.key 2>"$T/err" && retired2 "a Remote v2 private bundle" &&
       ! as old2 --bundle-info v2.pnp-drop.key 2>"$T/err" && retired2 "a Remote v2 private drop bundle" &&
       ! as old2 -q --to v2.pnp-drop msg 2>"$T/err" && retired2 "a Remote v2 drop bundle"' \
    "a Remote v2 bundle, private bundle, drop bundle or private drop bundle is refused"
check '! as old2 -q -d v2.pnp 2>"$T/err" && retired2 "a Remote v2 package" && [[ ! -e "$RD/old2/v2" ]] &&
       ! as old2 -q --remote-verify v2.pnp-rsig 2>"$T/err" && retired2 "a Remote v2 signature"' \
    "a Remote v2 package or signature is refused"

# ---- Remote v3 from before HQC (0.1.1-alpha.17): the same magics, other sizes; named, not called damaged
pre_hqc_files "$RD/old3"
check '! as old3 --bundle-info old.pnp-bundle 2>"$T/err" && pre_hqc "a Remote v3 bundle without HQC keys" &&
       grep -q "ask its owner for a new one" "$T/err" &&
       ! as old3 --bundle-info old.pnp-bundle.key 2>"$T/err" && pre_hqc "a Remote v3 private bundle without HQC keys" &&
       ! as old3 -q -d old.pnp 2>"$T/err" && pre_hqc "a Remote v3 package without an HQC ciphertext" && [[ ! -e "$RD/old3/old" ]]' \
    "a Remote v3 bundle, private bundle or package from 0.1.1-alpha.17 (before HQC) is refused, naming the change and the pnp that reads it"
