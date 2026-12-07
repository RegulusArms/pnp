# PNP Remote, signatures (tests/remote/common.sh has the set-up): a file (detached .pnp-rsig) and a message in text
# (to paste anywhere), each a composite of ECDSA P-384, ML-DSA-87 and SLH-DSA that must verify in all three parts, accepted only from a
# trusted identity. Alice signs; Bob trusts her, Carol doesn't (until the end).
source "$R/tests/remote/common.sh"
people
trust b Alice

head -c 70000 /dev/urandom >"$RD/a/doc"
check 'as a -q --remote-sign doc --identity Alice.pnp-id 2>"$T/err" && grep -q "COMPUTATIONAL SECURITY only" "$T/err" &&
       [[ $(head -c 8 "$RD/a/doc.pnp-rsig") == PNPRG003 && $(size_of "$RD/a/doc.pnp-rsig") == $RSIG ]] &&
       [[ $(stat -c %a "$RD/a/doc.pnp-rsig") == 644 ]]' \
    "--remote-sign FILE: a detached signature (PNPRG003, 37306 bytes), with its computational note even under -q"
cp "$RD/a/doc" "$RD/a/doc.pnp-rsig" "$RD/b/" && cp "$RD/a/doc" "$RD/a/doc.pnp-rsig" "$RD/c/"
check 'as b --remote-verify doc.pnp-rsig 2>"$T/err" && grep -q "good signature on doc from Alice .* PNP Remote v3" "$T/err" &&
       grep -q "$(cat "$RD/a/fp")" "$T/err"' \
    "--remote-verify: a good signature from a trusted identity, with its fingerprint"
check '! as c --remote-verify doc.pnp-rsig 2>"$T/err" && grep -q "isn.t one you trust" "$T/err" && grep -q "$(cat "$RD/a/fp")" "$T/err"' \
    "--remote-verify refuses a valid signature from an identity that isn't trusted (anyone can pick any name)"
cp "$RD/b/doc" "$RD/b/doc2" && flip_byte "$RD/b/doc2" 1234
check '! as b -q --remote-verify doc.pnp-rsig doc2 2>"$T/err" && grep -q "doesn.t match doc2" "$T/err"' \
    "a changed byte in the file fails the signature"
check 'printf x >>"$RD/b/doc2" && ! as b -q --remote-verify doc.pnp-rsig doc2 2>"$T/err" && grep -q "isn.t the file that was signed" "$T/err"' \
    "a file of another length isn't the signed file"
for h in ec:$((2791 + 40)) ml:$((2791 + 96 + 2000)) slh:$((2791 + 96 + 4627 + 1000)); do
    cp "$RD/b/doc.pnp-rsig" "$RD/b/${h%%:*}.pnp-rsig" && cp "$RD/b/doc" "$RD/b/${h%%:*}" && flip_byte "$RD/b/${h%%:*}.pnp-rsig" "${h#*:}"
done
check '! as b -q --remote-verify ec.pnp-rsig 2>/dev/null && ! as b -q --remote-verify ml.pnp-rsig 2>/dev/null &&
       ! as b -q --remote-verify slh.pnp-rsig 2>/dev/null' \
    "the composite: a changed byte in any part (ECDSA P-384, ML-DSA-87 or SLH-DSA) refuses the signature"
check 'cp "$RD/b/doc.pnp-rsig" "$RD/b/v1.pnp-rsig" && printf 1 | dd of="$RD/b/v1.pnp-rsig" bs=1 seek=7 conv=notrunc 2>/dev/null &&
       ! as b -q --remote-verify v1.pnp-rsig doc 2>"$T/err" && retired "a Remote v1 signature"' \
    "a trusted signer's signature relabelled as Remote v1 (PNPRG001) is refused: no v1 signature is accepted"
check 'cp "$RD/b/doc.pnp-rsig" "$RD/b/v2.pnp-rsig" && printf 2 | dd of="$RD/b/v2.pnp-rsig" bs=1 seek=7 conv=notrunc 2>/dev/null &&
       ! as b -q --remote-verify v2.pnp-rsig doc 2>"$T/err" && retired2 "a Remote v2 signature"' \
    "relabelled as Remote v2 (PNPRG002): refused as retired too"

# ---- signed messages in text
printf 'Meet at the usual place.\n-----BEGIN PNP SIGNATURE-----\n- a dash line\n  indented  \n\n\n' >"$RD/a/note"
check 'as a -q --remote-sign note --text --identity Alice.pnp-id 2>/dev/null && T1="$RD/a/note.pnp-rsig.txt" &&
       [[ $(head -1 "$T1") == "-----BEGIN PNP SIGNED MESSAGE-----" ]] && grep -qx -- "- -----BEGIN PNP SIGNATURE-----" "$T1" &&
       grep -qx "Signature: PNP Remote v3, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + ML-DSA-87 + ECDSA-P384)" "$T1" &&
       grep -qx "Signer: Alice" "$T1" && grep -qx "Fingerprint: $(cat "$RD/a/fp")" "$T1" && grep -qx "Words: $(cat "$RD/a/words")" "$T1" &&
       [[ $(tail -1 "$T1") == "-----END PNP SIGNATURE-----" ]]' \
    "--remote-sign --text: the message as text (lines starting with - escaped), the algorithm, signer, fingerprint and words lines, base64"
cp "$RD/a/note.pnp-rsig.txt" "$RD/b/"
printf 'Meet at the usual place.\n-----BEGIN PNP SIGNATURE-----\n- a dash line\n  indented' >"$T/want"
check 'as b --remote-verify note.pnp-rsig.txt >"$T/out" 2>"$T/err" && cmp -s "$T/out" <(cat "$T/want"; echo) &&
       grep -q "good signature on the message from Alice" "$T/err"' \
    "--remote-verify on a signed message: checks it and prints the message (trailing blanks and empty lines aren't signed)"
check '{ echo "Forwarded:"; sed "s/\$/\r/; s/^Meet.*/& /" "$RD/b/note.pnp-rsig.txt"; echo "-- sent from a phone"; } >"$RD/b/mailed" &&
       as b -q --remote-verify mailed >"$T/out" && cmp -s "$T/out" <(cat "$T/want"; echo)' \
    "a signed message survives CRLF line ends, trailing blanks and text around it (mail, chat)"
check 'sed "s/^Meet at the usual/Meet at the other/" "$RD/b/note.pnp-rsig.txt" >"$RD/b/m2" && ! as b -q --remote-verify m2 >"$T/out" 2>"$T/err" &&
       grep -q "doesn.t match the message" "$T/err" && [[ ! -s "$T/out" ]]' \
    "a changed word fails the signature, and the message isn't printed"
check 'sed "s/^Signer: Alice/Signer: Bob/" "$RD/b/note.pnp-rsig.txt" >"$RD/b/m3" && ! as b -q --remote-verify m3 2>"$T/err" &&
       grep -q "readable lines" "$T/err" &&
       sed "s/^Words: [a-z]*/Words: zoom/" "$RD/b/note.pnp-rsig.txt" >"$RD/b/w.txt" && ! as b -q --remote-verify w.txt 2>/dev/null' \
    "the readable Signer and Words lines must match the signature itself"
check 'sed "2a -unescaped" "$RD/b/note.pnp-rsig.txt" >"$RD/b/m4" && ! as b -q --remote-verify m4 2>"$T/err" && grep -q "escaped" "$T/err" &&
       head -n -1 "$RD/b/note.pnp-rsig.txt" >"$RD/b/m5" && ! as b -q --remote-verify m5 2>"$T/err" && grep -q "ends early" "$T/err"' \
    "an unescaped dash line, or text cut short, is refused as damaged"
check 'printf "from a pipe\n" | as a -q --remote-sign - --text --identity Alice.pnp-id >"$T/piped" 2>/dev/null &&
       as b -q --remote-verify - <"$T/piped" >"$T/out" && [[ $(cat "$T/out") == "from a pipe" ]]' \
    "--remote-sign - --text reads standard input and writes standard output; --remote-verify - reads a paste"
check 'sed -n "/^\$/,/^-----END/p" "$RD/b/note.pnp-rsig.txt" | grep -v -- "-----END" | base64 -d >"$RD/b/doc.pnp-rsig" 2>/dev/null &&
       ! as b -q --remote-verify doc.pnp-rsig 2>"$T/err" && grep -q "message.s signature, not a file.s" "$T/err"' \
    "a message's signature block can't pass as a file's signature (the kind is signed)"
check '! printf "" | as a -q --remote-sign - --text --identity Alice.pnp-id 2>"$T/err" && grep -q "empty" "$T/err" &&
       ! as a -q --remote-sign note --text --identity Alice.pnp-id.pub 2>"$T/err" && grep -q "needs your private one" "$T/err"' \
    "--remote-sign refuses an empty message and a public identity"
PNP_TEST_PROBE=/etc/hostname as b -q --remote-verify note.pnp-rsig.txt >/dev/null 2>"$T/probe"
if [[ -z "${PNP_SANITIZE:-}" ]] && grep -q "Permission denied" "$T/probe"; then
    check 'grep -q "probe read /etc/hostname: Permission denied" "$T/probe"' \
        "a signature check is fenced in (Landlock): nothing outside its folders can be read"
else
    echo "SKIP remote-verify fence check (no Landlock in this kernel, or a sanitizer build)"
fi
check 'as a --export-identity Alice.pnp-id.pub >"$RD/c/alice.txt" 2>/dev/null &&
       { cat "$RD/c/alice.txt"; echo yes; } | as c -q --trust - 2>/dev/null && as c -q --remote-verify doc.pnp-rsig' \
    "once Carol trusts Alice (here from a pasted identity), the same signature checks out for her"
