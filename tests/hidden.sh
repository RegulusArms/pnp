# Hidden files (--hide) and decoy keys (--decoy), docs/hidden.md: sourced by tests/run.sh, which provides check,
# fresh, flip, no_parts, rbyte, P8, tui, $PNP, $B and $T.

roff() { od -An -tu8 -j 24 -N8 "$1" | tr -d ' '; }  # a plain key's range: offset
rlen() { od -An -tu8 -j 32 -N8 "$1" | tr -d ' '; }  # and length

# --- --hide: one container, several files, each at its own random range with its own key
fresh
mkdir "$T/w/sec"
head -c 2700000 /dev/urandom >"$T/w/cover"
head -c 600000 /dev/urandom >"$T/w/A"
head -c 300000 /dev/urandom >"$T/w/B"
check '"$PNP" -q "$T/w/cover" --hide "$T/w/A" --hidden-key-out "$T/w/sec/A.key" --hide "$T/w/B" --hidden-key-out "$T/w/sec/B.key" &&
       [[ $(stat -c %s "$T/w/cover.pnp") == $((24 + (4 << 20))) && $(stat -c %s "$T/w/sec/A.key") == $((24 + 64 + 600000)) &&
          $(head -c 8 "$T/w/sec/A.key") == PNPKY003 && $(stat -c %a "$T/w/sec/B.key") == 600 ]] &&
       cmp -s <(head -c 24 "$T/w/cover.pnp" | tail -c 16) <(head -c 24 "$T/w/sec/B.key" | tail -c 16)' \
    "--hide: the container's size comes from the file alone (4 MiB for 2.7 MB), and each hidden key looks like a key for it (same header and ID)"
check '"$B/xorcheck" "$T/w/cover" "$T/w/cover.pnp" "$T/w/cover.pnp.key" && "$B/xorcheck" "$T/w/A" "$T/w/cover.pnp" "$T/w/sec/A.key" &&
       "$B/xorcheck" "$T/w/B" "$T/w/cover.pnp" "$T/w/sec/B.key"' \
    "--hide: every key opens its own range to its own file, and passes the independent check (xorcheck)"
check '"$PNP" -q -d -o "$T/w/o0" "$T/w/cover.pnp" && "$PNP" -q -d -k "$T/w/sec/A.key" -o "$T/w/oA" "$T/w/cover.pnp" &&
       "$PNP" -q -d -k "$T/w/sec/B.key" -o "$T/w/oB" "$T/w/cover.pnp" &&
       cmp -s "$T/w/o0" "$T/w/cover" && cmp -s "$T/w/oA" "$T/w/A" && cmp -s "$T/w/oB" "$T/w/B"' \
    "--hide: each key decrypts its own file"
ok=1
for p in "cover.pnp.key sec/A.key" "cover.pnp.key sec/B.key" "sec/A.key sec/B.key"; do
    set -- $p
    a=$(roff "$T/w/$1") la=$(($(rlen "$T/w/$1") + 16)) b=$(roff "$T/w/$2") lb=$(($(rlen "$T/w/$2") + 16)) n=$((4 << 20))
    (((b - a + n) % n < la || (a - b + n) % n < lb)) && ok=0
done
check '((ok))' "--hide: no two ranges overlap (round the circle)"
check '"$PNP" --verify -k "$T/w/sec/A.key" "$T/w/cover.pnp" 2>"$T/err" &&
       grep -q "600000 bytes at offset $(roff "$T/w/sec/A.key") of a container of 4194304" "$T/err"' \
    "--verify says where a key's range is (for --decoy --at)"
cp "$T/w/cover.pnp" "$T/w/ct"
flip "$T/w/cover.pnp" "$(rbyte "$T/w/sec/A.key" "$T/w/ct" 1000)"
check '! "$PNP" -q --verify -k "$T/w/sec/A.key" "$T/w/cover.pnp" 2>/dev/null && "$PNP" -q --verify -k "$T/w/sec/B.key" "$T/w/cover.pnp" &&
       "$PNP" -q --verify "$T/w/cover.pnp"' \
    "--hide: a flipped bit in one hidden range fails only that range's check"
cp "$T/w/ct" "$T/w/cover.pnp"
check '! "$PNP" -q -o "$T/w/x.pnp" "$T/w/cover" --hide "$T/w/A" --hide "$T/w/B" --hidden-key-out "$T/w/sec/x.key" 2>"$T/err" &&
       grep -q "one --hidden-key-out for each --hide" "$T/err" && [[ ! -e "$T/w/x.pnp" ]]' \
    "--hide needs its own --hidden-key-out for each file (pnp never names a hidden key)"
check '! "$PNP" -q -o "$T/w/x.pnp" "$T/w/cover" --hide "$T/w/A" --hidden-key-out "$T/w/sec" 2>"$T/err" && grep -q "is a folder" "$T/err" &&
       [[ ! -e "$T/w/x.pnp" ]]' \
    "--hidden-key-out must be a file name, not a folder"
head -c 1600000 /dev/urandom >"$T/w/big"
check '! "$PNP" -q -o "$T/w/x.pnp" "$T/w/cover" --hide "$T/w/big" --hidden-key-out "$T/w/sec/big.key" 2>"$T/err" &&
       grep -q "don.t fit.*--size" "$T/err" && [[ ! -e "$T/w/x.pnp" && ! -e "$T/w/sec/big.key" && ! -e "$T/w/x.pnp.key" ]] && no_parts' \
    "--hide refuses hidden files that don't fit beside the file (suggesting --size), and writes nothing"
check '"$PNP" -q --size 5M -o "$T/w/x.pnp" "$T/w/cover" --hide "$T/w/big" --hidden-key-out "$T/w/sec/big.key" &&
       "$B/xorcheck" "$T/w/big" "$T/w/x.pnp" "$T/w/sec/big.key"' \
    "--hide with a larger --size fits them"
check '! "$PNP" -q --format 2 -o "$T/w/y.pnp" "$T/w/cover" --hide "$T/w/A" --hidden-key-out "$T/w/sec/y.key" 2>"$T/err" &&
       grep -q "needs a container" "$T/err"' \
    "--hide is refused with --format 2"
check '! "$PNP" -q -o "$T/w/y.pnp" "$T/w/cover" --hide "$T/w/cover" --hidden-key-out "$T/w/sec/y.key" 2>"$T/err" &&
       grep -q "given twice" "$T/err"' \
    "--hide refuses the file being encrypted as a hidden file"
check '"$PNP" -q --shares 2 --key-form padded "${P8[@]}" --size 1M -o "$T/w/s.pnp" "$T/w/A" --hide "$T/w/B" --hidden-key-out "$T/w/sec/sB" &&
       [[ $(head -c 8 "$T/w/sec/sB.1") == PNPSP003 && $(stat -c %s "$T/w/sec/sB.2") == $((26 + 52 + 64 + (1 << 20))) ]] &&
       ! cmp -s <(tail -c +27 "$T/w/sec/sB.1" | head -c 52) <(tail -c +27 "$T/w/s.pnp.key.1" | head -c 52) &&
       "$PNP" -q -d -k "$T/w/sec/sB.2" -k "$T/w/sec/sB.1" --passphrase-file "$T/pass" -o "$T/w/oS" "$T/w/s.pnp" && cmp -s "$T/w/oS" "$T/w/B"' \
    "--hide with --shares, --key-form padded and --protect: the hidden key is shares too (HKEY.1, .2), with its own salt, and decrypts"
# where ranges go: each key's offset uniform on the circle, whatever else is there (docs/hidden.md, "Placement").
# 300 encryptions of two 26-byte ranges in a 256-byte container: each offset's quarter counted (75 expected each;
# 37-113 is 5 standard deviations either side)
printf 0123456789 >"$T/w/c10" && printf abcdefghij >"$T/w/h10"
: >"$T/w/offs" && bad=0
for i in $(seq 300); do
    "$PNP" -q -f --size 256 "$T/w/c10" --hide "$T/w/h10" --hidden-key-out "$T/w/h10.key" || bad=1
    echo "$(roff "$T/w/c10.pnp.key") $(roff "$T/w/h10.key")" >>"$T/w/offs"
done
# The distance from one range to the other is uniform too (26 + a gap uniform on 0..204): its halves 150 +- 43
check '((bad == 0)) && awk "{c[int(\$1/64)]++; h[int(\$2/64)]++; d = (\$2 - \$1 + 256) % 256; if (d < 26 || d > 230) bad++; lo += d < 128}
       END {for (i = 0; i < 4; i++) if (c[i] < 37 || c[i] > 113 || h[i] < 37 || h[i] > 113) bad++;
            if (lo < 107 || lo > 193) bad++; exit bad > 0}" "$T/w/offs"' \
    "--hide places ranges so that each key's offset and the gap between them are uniform (300 layouts of two ranges), never overlapping"
check '"$PNP" -q -f --size 52 "$T/w/c10" --hide "$T/w/h10" --hidden-key-out "$T/w/h10.key" &&
       "$B/xorcheck" "$T/w/c10" "$T/w/c10.pnp" "$T/w/c10.pnp.key" && "$B/xorcheck" "$T/w/h10" "$T/w/c10.pnp" "$T/w/h10.key"' \
    "--hide with no room to spare (two 26-byte ranges filling a 52-byte container) works"

# --- --decoy: a key made later, from the container alone, that opens a range of it to an innocent file
head -c 500000 /dev/urandom >"$T/w/innocent"
mkdir "$T/w/away" && mv "$T/w/cover.pnp.key" "$T/w/sec" "$T/w/away/" # every real key out of reach
cp "$T/w/cover.pnp" "$T/w/ct" && touch -d '2025-01-01 12:00' "$T/w/cover.pnp"
Aoff=$(roff "$T/w/away/sec/A.key")
check '"$PNP" --decoy "$T/w/innocent" --at "$Aoff" --key-out "$T/w/d.key" "$T/w/cover.pnp" 2>"$T/err" &&
       grep -q "opens 500000 bytes at offset $Aoff" "$T/err" && cmp -s "$T/w/cover.pnp" "$T/w/ct" &&
       "$PNP" -q -d -k "$T/w/d.key" -o "$T/w/oD" "$T/w/cover.pnp" && cmp -s "$T/w/oD" "$T/w/innocent"' \
    "--decoy over a hidden file's range, made with every real key absent: it decrypts to the innocent file, and the container is unchanged"
check '"$B/xorcheck" "$T/w/innocent" "$T/w/cover.pnp" "$T/w/d.key" && [[ $(stat -c %s "$T/w/d.key") == $((24 + 64 + 500000)) &&
       $(head -c 8 "$T/w/d.key") == PNPKY003 && $(stat -c %a "$T/w/d.key") == 600 ]]' \
    "a decoy key is an ordinary key: same header, same size rule, and the independent check (xorcheck) passes it"
check '[[ $(stat -c %Y "$T/w/d.key") == $(stat -c %Y "$T/w/cover.pnp") ]]' \
    "a decoy key takes the container's modification time"
check '"$PNP" -q --verify -k "$T/w/away/sec/A.key" "$T/w/cover.pnp" && "$PNP" -q --verify -k "$T/w/away/cover.pnp.key" "$T/w/cover.pnp"' \
    "after a decoy over it, the hidden file's key and the file's own key still decrypt"
check 'grep -q "would get a container of 1 MiB, not 4 MiB" "$T/err"' \
    "--decoy warns when nothing shown explains the container's size"
check '! "$PNP" -q --decoy "$T/w/innocent" --at "$(roff "$T/w/away/cover.pnp.key")" --check-against "$T/w/away/cover.pnp.key" --key-out "$T/w/d2.key" "$T/w/cover.pnp" 2>"$T/err" &&
       grep -q "would overlap" "$T/err" && [[ ! -e "$T/w/d2.key" ]]' \
    "--decoy --check-against refuses a range overlapping a key already shown"
# (a smaller innocent file this time: the 994,272 bytes outside the two ranges shown are split in two gaps at random,
# and another 500,016-byte range fits in neither about once in a hundred layouts, which pnp rightly refuses)
head -c 100000 /dev/urandom >"$T/w/innocent2"
check '"$PNP" --decoy "$T/w/innocent2" --check-against "$T/w/away/cover.pnp.key" --check-against "$T/w/d.key" --key-out "$T/w/d3.key" "$T/w/cover.pnp" 2>"$T/err" &&
       ! grep -q "note: a file of" "$T/err" && "$PNP" -q -d -k "$T/w/d3.key" -o "$T/w/oD3" "$T/w/cover.pnp" && cmp -s "$T/w/oD3" "$T/w/innocent2" &&
       a=$(roff "$T/w/d3.key") && c=$(roff "$T/w/away/cover.pnp.key") && b=$(roff "$T/w/d.key") && n=$((4 << 20)) &&
       (((c - a + n) % n >= 100016 && (a - c + n) % n >= 2700016 && (b - a + n) % n >= 100016 && (a - b + n) % n >= 500016))' \
    "--decoy at a random place stays clear of the keys already shown (and the cover's key explains the size: no warning)"
check '! "$PNP" -q --decoy "$T/w/innocent" -f --key-out "$T/w/away/cover.pnp.key" "$T/w/cover.pnp" 2>"$T/err" &&
       grep -q "never replaces it, even with -f" "$T/err" && "$PNP" -q --verify -k "$T/w/away/cover.pnp.key" "$T/w/cover.pnp"' \
    "--decoy never replaces a key of the same container, even with -f"
check '! "$PNP" -q --decoy "$T/w/innocent" "$T/w/cover.pnp" 2>"$T/err" && grep -q "say where the decoy key goes with --key-out" "$T/err"' \
    "--decoy needs --key-out (FILE.pnp.key is usually the real key)"
check '! "$PNP" -q --decoy "$T/w/big" --key-out "$T/w/d4.key" "$T/w/c10.pnp" 2>"$T/err" && grep -q "too large" "$T/err" &&
       [[ ! -e "$T/w/d4.key" ]]' \
    "--decoy refuses an innocent file larger than a range can be"
"$PNP" -q --format 2 -o "$T/w/v2.pnp" "$T/w/A" 2>/dev/null
check '! "$PNP" -q --decoy "$T/w/innocent" --key-out "$T/w/d5.key" "$T/w/v2.pnp" 2>"$T/err" && grep -q "need a container" "$T/err"' \
    "--decoy refuses a format 2 ciphertext"
mkdir "$T/w/dsh"
check '"$PNP" -q --decoy "$T/w/innocent" --shares 2 --key-form padded "${P8[@]}" --key-out "$T/w/dsh" "$T/w/cover.pnp" &&
       [[ $(head -c 8 "$T/w/dsh/cover.pnp.key.1") == PNPSP003 && $(stat -c %s "$T/w/dsh/cover.pnp.key.2") == $((26 + 52 + 64 + (4 << 20))) ]] &&
       "$PNP" -q -d -k "$T/w/dsh/cover.pnp.key.1" -k "$T/w/dsh/cover.pnp.key.2" --passphrase-file "$T/pass" -o "$T/w/oD6" "$T/w/cover.pnp" &&
       cmp -s "$T/w/oD6" "$T/w/innocent"' \
    "--decoy with --shares, --key-form padded and --protect: shares as long as the container's key, and they decrypt"
for bad in "--at 5" "--check-against $T/w/d.key" "--decoy $T/w/innocent --hide $T/w/A --hidden-key-out $T/w/z" \
    "--decoy $T/w/innocent --size 1M" "--decoy $T/w/innocent -o $T/w/z" "-d --decoy $T/w/innocent"; do
    check '! "$PNP" -q $bad --key-out "$T/w/z" "$T/w/cover.pnp" 2>/dev/null && [[ ! -e "$T/w/z" ]]' "a usage error: $bad"
done

# --- the interactive mode: hidden files on the encrypt screen, a key choice on the decrypt screen, d for a decoy
rm -rf "$T/tw" "$T/media" && mkdir -p "$T/tw" "$T/media/KEYS" "$T/media/OTHER"
echo "the cover file" >"$T/tw/a.txt" && echo "the secret" >"$T/tw/s.txt" && cp "$T/tw/a.txt" "$T/a.orig" && cp "$T/tw/s.txt" "$T/s.orig"
# .., a.txt, s.txt: j Enter; rows key-goes-to, split, lock, format, size, key form, hidden files: jjjjjj Enter; the
# file (s.txt, the only other), its drive (OTHER: offered first, as it isn't the code cylinder), its name (s.txt.key);
# then the hidden row and [Encrypt]: jj Enter
tui 'j\rjjjjjj\r\r\r\rjj\r\nq'
check '"$B/xorcheck" "$T/a.orig" "$T/tw/a.txt.pnp" "$T/media/KEYS/a.txt.pnp.key" && "$B/xorcheck" "$T/s.orig" "$T/tw/a.txt.pnp" "$T/media/OTHER/s.txt.key" &&
       [[ ! -e "$T/tw/a.txt.pnp.key" && $(stat -c %s "$T/tw/a.txt.pnp") == $((24 + (1 << 20))) ]] && grep -q "hidden s.txt, its key:" "$T/tui.out"' \
    "interactive: a hidden file chosen on the encrypt screen goes into the same container, its key to another drive"
rm "$T/tw/a.txt" "$T/tw/s.txt"
# .., a.txt.pnp: the decrypt screen starts on [Decrypt]; k: Write to, Enter, a name; j [Decrypt]. Then again with the
# other key (kk: the key row, l) . The drives' order isn't fixed, so the two runs must give the two files, in any order.
tui 'j\rk\ro1\rj\r\nq'
check 'grep -q "Key for a.txt.pnp *< 1 of 2" "$T/tui.out"' "interactive: the decrypt screen offers every key found for a container (here 2)"
tui 'j\rkklj\ro2\rj\r\nq'
check '[[ -f "$T/tw/o1" && -f "$T/tw/o2" ]] && { { cmp -s "$T/tw/o1" "$T/a.orig" && cmp -s "$T/tw/o2" "$T/s.orig"; } ||
       { cmp -s "$T/tw/o1" "$T/s.orig" && cmp -s "$T/tw/o2" "$T/a.orig"; }; }' \
    "interactive: choosing the key and the output's name decrypts the file or the hidden file"
echo "an innocent note" >"$T/tw/i.txt"
off=$(roff "$T/media/OTHER/s.txt.key")
# .., a.txt.pnp, i.txt, o1, o2: j d, the innocent file (i.txt, first); rows opens-to, where, two keys shown?, key goes to,
# split, lock, key form, replace (the cylinder has a key of that name), [Make]: j Enter the offset; jjj h (another
# place for the key: not the cylinder, so no replace row); jjjj [Make]
tui "jd\\rj\\r$off\\rjjjhjjjj\\r\\nq"
dk=$(ls "$T/tw/a.txt.pnp.key" "$T/media/OTHER/a.txt.pnp.key" 2>/dev/null)
check '[[ -n "$dk" ]] && "$PNP" -q -d -k "$dk" -o "$T/tw/od" "$T/tw/a.txt.pnp" && cmp -s "$T/tw/od" "$T/tw/i.txt" &&
       [[ $(roff "$dk") == "$off" ]] && "$PNP" -q --verify -k "$T/media/OTHER/s.txt.key" "$T/tw/a.txt.pnp" &&
       grep -q "Decoy key for a.txt.pnp" "$T/tui.out"' \
    "interactive: d on a container makes a decoy key at the offset typed, and the hidden key still decrypts"
# a container whose name carries a terminal control sequence (OSC 0 sets the window title): the line printed off the
# full screen before the decoy is made shows it with ?, and the sequence's bytes never reach the terminal
EV="zz$(printf '\033]0;PWNED\a').pnp"
cp "$T/tw/a.txt.pnp" "$T/tw/$EV"
# the last entry, d, the innocent file (i.txt, first); rows opens-to, where, already shown (one per key found for the
# container: 3), key goes to, split, lock, key form, [Make]: 9 j, Enter
tui 'Gd\rjjjjjjjjj\r\nq'
check 'grep -aqF "a decoy key for zz?]0;PWNED?.pnp" "$T/tui.out" && ! grep -aqF "$(printf "\033]0;")" "$T/tui.out" &&
       grep -q "Decoy key made" "$T/tui.out"' \
    "interactive: a decoy for a container with control characters in its name shows them as ? off the full screen"
