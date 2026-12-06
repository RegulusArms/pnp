# PNP Remote's layer processes (src/rlayer.c, tests/remote/common.sh has the set-up): started before anything secret
# exists in the main process, a worker per package for each layer, the pipes kept in step, a failing source or layer
# stopping the pair for the rest of the run. Bob makes bundles for Alice (and for AliceP, whose identity is locked with
# a passphrase); Alice sends him packages. The memory checks need test builds' hooks:
#   PNP_TEST_LAYER_SCAN   each layer process scans its own memory for markers kept beside the main process's secrets
#                         (rlayer.h rl_test_mark): one line per process, "clean; planted: found" when all is well
#   PNP_TEST_OLD_ORDER    the layer processes forked where 0.1.1-alpha.15 forked them, after the keys were read: the
#                         mutation those checks must fail on
#   PNP_TEST_LAYER_DUMP   each worker's and parent's writable memory, for comparing runs (the differential check)
#   PNP_TEST_NO_WORKER    each parent does its packages itself: the mutation the differential check must fail on
# and pnp-test --test-layers BKEY:PKG..., which checks packages one after another with one pair of layer processes, as
# a long interactive session does.
source "$R/tests/remote/common.sh"
people
trust a Bob && trust b Alice
mkdir -p "$RD/media"

# the scan lines in $1: N of them, every one clean (and each planted marker found), none FOUND, FAILED or MISSING
scan_ok() {
    [[ $(grep -c "^layer .* scan (" "$1") == "$2" ]] && ! grep "^layer .* scan (" "$1" | grep -q "FOUND\|FAILED\|MISSING" &&
        [[ $(grep "^layer .* scan (" "$1" | grep -v "after its wipe" | grep -c "planted: found") == $(($2 * 3 / 4)) ]]
}
# with the memory checks under a sanitizer, AddressSanitizer's shadow memory (terabytes, mapped readable) would be
# scanned too: those checks are left to the plain build
SCAN=1
[[ -n ${PNP_SANITIZE:-} ]] && SCAN= && echo "SKIP the layer processes' memory checks (a sanitizer build)"

# ---- the memory checks: no layer process holds what the main process read after starting them
# AliceP: a locked identity; Bob's bundles for Alice (2 keys) and AliceP (3); Bob's locked bundle for Alice (1 key)
as a -q --remote-identity AliceP --protect --kdf-memory 8 --passphrase-file "$T/pass" >/dev/null
cp "$RD/a/AliceP.pnp-id.pub" "$RD/b/" && trust b AliceP
BA=$(bundle Bob Alice 4) && BAN=$(basename "$BA")
BP=$(bundle Bob AliceP 4) && BPN=$(basename "$BP")
BL=$(bundle Bob Alice 2 --protect --kdf-memory 8 --passphrase-file "$T/pass") && BLN=$(basename "$BL")
echo "a message" >"$RD/a/msg"
if [[ -n $SCAN ]]; then
    check 'PNP_TEST_LAYER_SCAN=1 as a -q --to "$BPN" --identity AliceP.pnp-id --passphrase-file "$T/pass" --reply 1 -o s1.pnp msg 2>"$T/err" &&
           scan_ok "$T/err" 8 && cp "$RD/a/s1.pnp" "$RD/b/"' \
        "sending with a locked identity and --reply: no layer process holds the identity, in its parent, its worker or after the wipe"
    check 'PNP_TEST_LAYER_SCAN=1 as b -q --verify s1.pnp 2>"$T/err" && scan_ok "$T/err" 8 &&
           PNP_TEST_LAYER_SCAN=1 as b -q -d -o s1 s1.pnp 2>"$T/err" && scan_ok "$T/err" 8 && cmp -s "$RD/b/s1" "$RD/a/msg"' \
        "--verify and -d: neither layer holds the other's keys, and no parent holds any (markers beside each in the main process)"
    as a -q --to "$BLN" --identity Alice.pnp-id -o s2.pnp msg 2>/dev/null && cp "$RD/a/s2.pnp" "$RD/b/"
    check 'PNP_TEST_LAYER_SCAN=1 as b -q -d -o s2 --passphrase-file "$T/pass" s2.pnp 2>"$T/err" && scan_ok "$T/err" 8 &&
           cmp -s "$RD/b/s2" "$RD/a/msg"' \
        "-d with a locked bundle: neither layer holds the bundle's key"
    # the mutation: forked as 0.1.1-alpha.15 did, the same checks find what each layer inherited
    as a -q --to "$BLN" --identity Alice.pnp-id -o s3.pnp msg 2>/dev/null && cp "$RD/a/s3.pnp" "$RD/b/"
    check 'PNP_TEST_OLD_ORDER=1 PNP_TEST_LAYER_SCAN=1 as a -q --to "$BPN" --identity AliceP.pnp-id --passphrase-file "$T/pass" -o m1.pnp msg 2>"$T/err";
           grep -q "^layer inner worker scan (start): FOUND .*\[identity\]" "$T/err" &&
           grep -q "^layer outer worker scan (start): FOUND .*\[identity\]" "$T/err" && ! scan_ok "$T/err" 8' \
        "the checks fail with the layers forked late (0.1.1-alpha.15's order): the sender's identity in both"
    check 'PNP_TEST_OLD_ORDER=1 PNP_TEST_LAYER_SCAN=1 as b -q --verify --passphrase-file "$T/pass" s3.pnp 2>"$T/err";
           grep -q "^layer inner worker scan (start): FOUND \[McEliece key\] \[sntrup1277 key\] \[P-384 key\] \[bundle key\]" "$T/err" &&
           grep -q "^layer outer worker scan (start): FOUND \[FrodoKEM key\] \[ML-KEM key\] \[bundle key\]" "$T/err" &&
           grep -q "^layer inner parent scan (between packages): FOUND \[FrodoKEM key\] \[ML-KEM key\] \[McEliece key\] \[sntrup1277 key\] \[P-384 key\] \[bundle key\]" "$T/err"' \
        "the checks fail with the layers forked late: each layer holds the other's keys and the bundle key"
fi

# ---- one pair of layer processes for many packages (pnp-test --test-layers: each package checked, as --verify)
for i in 1 2 3; do as a -q --to "$BAN" --identity Alice.pnp-id -o t$i.pnp msg 2>/dev/null; done
cp "$RD/a"/t?.pnp "$RD/b/"
tl() { (cd "$RD/b" && "$PNP" --test-layers "$@"); } # tl BKEY:PKG...
K="$(basename "$BA").key"
check 'tl "$K:t1.pnp" "$K:t2.pnp" 2>"$T/err" && grep -qx "encrypting before a key: bad request (no key yet)" "$T/err" &&
       grep -qx "package 1: checks out" "$T/err" && grep -qx "package 2: checks out" "$T/err"' \
    "a worker asked to encrypt before it has a key refuses; packages one after another, each in workers of its own"
# back to back, as fast as they come: every answer must match its request (a frame read by the wrong process, or one
# read too many, would be out of step and stop the run)
MANY=()
for i in $(seq 8); do MANY+=("$K:t1.pnp" "$K:t2.pnp" "$K:t3.pnp"); done
check 'tl "${MANY[@]}" 2>"$T/err" && [[ $(grep -c "^package [0-9]*: checks out$" "$T/err") == 24 ]]' \
    "24 packages back to back with one pair of layer processes: every one checks out"
check 'PNP_TEST_LAYER_CTR=0xfffffffe tl "$K:t1.pnp" "$K:t2.pnp" "$K:t3.pnp" 2>"$T/err" &&
       [[ $(grep -c "^package [0-9]*: checks out$" "$T/err") == 3 ]]' \
    "the frames' counters wrap from 0xffffffff to 0 as an ordinary step"
# a parent that can't fork a worker: that package fails, the pair goes on (no restart needed)
check '! PNP_TEST_FORK_FAIL=inner:1 tl "$K:t1.pnp" "$K:t2.pnp" 2>"$T/err" &&
       grep -qx "package 1: .*can.t start the inner layer.s worker process: Resource temporarily unavailable" "$T/err" &&
       grep -qx "package 2: checks out" "$T/err" && grep -qx "encrypting before a key: bad request (no key yet)" "$T/err"' \
    "a worker that can't be forked: that package fails with the reason, and the next one works"
check '! PNP_TEST_FORK_FAIL=outer:1 tl "$K:t1.pnp" "$K:t2.pnp" "$K:t3.pnp" 2>"$T/err" &&
       grep -qx "package 1: .*can.t start the outer layer.s worker process: Resource temporarily unavailable" "$T/err" &&
       grep -qx "package 2: checks out" "$T/err" && grep -qx "package 3: checks out" "$T/err"' \
    "the outer worker can't be forked: the inner one, already started, is ended cleanly, and the next packages work"
# a layer that answers wrongly or stops: that package fails, and so does every later one ("restart pnp")
check '! PNP_TEST_LAYER_OVERSIZE=inner:2 tl "$K:t1.pnp" "$K:t2.pnp" 2>"$T/err" &&
       grep -q "^package 1: .*the inner layer.s process answered with more than was asked for; nothing was written: restart pnp" "$T/err" &&
       grep -qx "package 2: the layer processes have stopped: restart pnp" "$T/err"' \
    "a layer answering with more than was asked for stops the pair; it is never read on its say-so"
check '! PNP_TEST_LAYER_BADCTR=outer:3 tl "$K:t1.pnp" "$K:t2.pnp" 2>"$T/err" &&
       grep -q "^package 1: .*the outer layer.s process answered out of step; nothing was written: restart pnp" "$T/err" &&
       grep -qx "package 2: the layer processes have stopped: restart pnp" "$T/err"' \
    "an answer whose counter isn't its request's stops the pair"
check '! PNP_TEST_LAYER_CRASH=inner:3 tl "$K:t1.pnp" "$K:t2.pnp" 2>"$T/err" &&
       grep -q "^package 1: .*the inner layer.s process stopped (exit 9); nothing was written: restart pnp" "$T/err" &&
       grep -qx "package 2: the layer processes have stopped: restart pnp" "$T/err"' \
    "a worker that stops ends its parent too: the package fails, and the pair isn't restarted late"

# ---- the differential check: what package A leaves where package B is handled. Bytes of B's worker (and of each
# parent, after A) that depend on A's key: the same in every run with key 1, the same in every run with key 2, and
# different between the two. Three runs with K1 and two with K2, taken in turns (a byte that varies anyway, a pid,
# would have to repeat by chance in all of them to count, and one that only grows can't follow the key), each with the same names and environment, under setarch -R (no address
# randomisation, so the dumps line up) on one CPU (rseq's CPU number is in memory too). B's worker must show none,
# and with PNP_TEST_NO_WORKER (each parent doing its packages itself) it must show many, or the check isn't seeing
# anything. Decrypting only: encrypting draws fresh randomness each time, so there the masked secrets checked above
# (and RL_END's own scan) are what shows the wipe.
L="$T/ldiff"
mkdir -p "$L"
for k in k1 k2 k3; do
    mkdir -p "$RD/$k" && as b -q --remote-keygen 1 --identity Bob.pnp-id --for Alice.pnp-id.pub -o "$RD/$k" 2>/dev/null &&
        cp "$RD/$k"/*.pnp-bundle "$RD/a/$k.pnp-bundle" && as a -q --to "$k.pnp-bundle" --identity Alice.pnp-id -o "$RD/$k/p.pnp" msg 2>/dev/null
done
CPU=$(taskset -pc $$ 2>/dev/null | sed 's/.*: //; s/[-,].*//')
ldiff_run() { # $1: k1 or k2 (package A's key), $2: where the dumps go; then the environment to add
    local k=$1 out=$2
    shift 2
    cp "$RD/$k"/*.key "$L/a.key" && cp "$RD/$k/p.pnp" "$L/a.pnp" && cp "$RD/k3"/*.key "$L/b.key" && cp "$RD/k3/p.pnp" "$L/b.pnp" &&
        rm -rf "$L/d" && mkdir "$L/d" &&
        (cd "$L" && env "$@" PNP_TEST_LAYER_DUMP="$L/d" taskset -c "$CPU" setarch -R "$PNP" --test-layers a.key:a.pnp b.key:b.pnp 2>"$L/err") &&
        grep -qx "package 2: checks out" "$L/err" && rm -rf "$out" && mv "$L/d" "$out"
}
keydep() { # $1: run-name prefix; for each dump, how many bytes depend on A's key
    local p=$1 f
    for f in worker-inner-2 worker-outer-2 parent-inner-1 parent-outer-1; do # B is package 2
        [[ -s "$L/${p}1a/$f.dump" ]] || { echo "$f: no dump"; continue; }
        cmp -l "$L/${p}1a/$f.dump" "$L/${p}2a/$f.dump" | awk '{print $1}' | sort >"$L/diff" || true
        for o in 1a:1b 1a:1c 2a:2b; do
            cmp -l "$L/${p}${o%:*}/$f.dump" "$L/${p}${o#*:}/$f.dump" | awk '{print $1}'
        done | sort -u >"$L/noise"
        comm -23 "$L/diff" "$L/noise" >"$L/keydep"
        echo "$f: $(wc -l <"$L/keydep") (noise $(wc -l <"$L/noise"))"
        local o r # the first few, with each run's byte there, so a failure can be looked into
        for o in $(head -3 "$L/keydep"); do
            echo "  $f byte $o:$(for r in 1a 1b 1c 2a 2b; do od -An -tx1 -j $((o - 1)) -N 1 "$L/$p$r/$f.dump"; done | tr -d '\n')" >&2
        done
    done
}
if [[ -n $SCAN && -n $CPU ]] && taskset -c "$CPU" setarch -R true 2>/dev/null; then
    for m in "" NO_WORKER; do
        p=${m:+n}x
        for r in 1a 2a 1b 2b 1c; do # interleaved: a value that only grows (a pid) can't line up with the key
            ldiff_run "k${r:0:1}" "$L/$p$r" ${m:+PNP_TEST_$m=1} X=1 || echo "differential run $p$r failed: $(cat "$L/err")"
        done
        keydep "$p" >"$L/$p.result" 2>"$L/$p.bytes"
    done
    echo "differential check, with workers: $(tr '\n' ';' <"$L/x.result")"
    echo "differential check, without (the mutation): $(tr '\n' ';' <"$L/nx.result")"
    [[ -s "$L/x.bytes" ]] && cat "$L/x.bytes"
    check '[[ $(grep -c "^[a-z-]*-[12]: 0 (noise" "$L/x.result") == 4 ]]' \
        "no byte that depends on package A's key is in package B's workers, or in either parent after A"
    check '[[ $(awk "/^worker-.*-2: [0-9]+/ && \$2 > 100" "$L/nx.result" | wc -l) == 2 ]]' \
        "the same check finds A's key-dependent bytes when each parent does its packages itself (the mutation)"
else
    echo "SKIP the differential check (setarch -R or taskset isn't allowed here, or a sanitizer build)"
fi

# ---- a random source failing in a worker stops the pair: no later package uses it again
head -c 4096 "$T/rng" >"$T/rng-bad" && head -c 65536 /dev/zero >>"$T/rng-bad" # the start-up test's bytes, then stuck
check '! PNP_TEST_HWRNG="$T/rng-bad" as a -q --to "$BAN" --identity Alice.pnp-id -o bad.pnp msg 2>"$T/err" &&
       grep -q "failed a health test.*restart pnp" "$T/err" && [[ ! -e "$RD/a/bad.pnp" ]] && no_parts' \
    "a source failing its health test in a worker: named, nothing written, and the run says restart pnp"

# ---- Ctrl-C in the middle of a container: the exchange in hand is finished, then the run stops cleanly
truncate -s 600M "$RD/a/big"
BB=$(bundle Bob Alice 1) && BBN=$(basename "$BB")
(cd "$RD/a" && XDG_STATE_HOME="$RD/a/state" exec "$PNP" -q --to "$BBN" --identity Alice.pnp-id -o big.pnp big 2>"$T/err") &
pid=$!
for _ in $(seq 1200); do # until the package's part file has 4 MiB: the container is going through the layers
    part=$(find "$RD/a" -name ".big.pnp.*.pnp-part" | head -1)
    [[ -n $part && $(stat -c %s "$part" 2>/dev/null || echo 0) -ge $((4 << 20)) ]] && break
    sleep 0.05
done
kill -INT "$pid"
wait "$pid"
status=$?
check '[[ $status == 130 && ! -e "$RD/a/big.pnp" ]] && no_parts && ! grep -q "out of step\|restart pnp\|stopped (" "$T/err"' \
    "Ctrl-C while the container goes through the layers: the run stops by the signal, nothing written, the layers ended in step"
rm -f "$RD/a/big"

# ---- the interactive mode: one pair for the whole session, forked before anything else
mkdir -p "$RD/ts" && cd "$RD/ts" || exit 1
cp "$RD/a/AliceP.pnp-id" "$BP" "$RD/ts/" # AliceP's identity (locked) and Bob's bundle for her
mv "$RD/ts/$BPN" "$RD/ts/Bob-for-AliceP.pnp-bundle"
echo "from Bob" >"$RD/b/hello" && as a -q --remote-keygen 1 --identity Alice.pnp-id --for Bob.pnp-id.pub -o "$RD/ts" 2>/dev/null
mv "$RD/ts"/Alice-for-Bob-*.pnp-bundle.key "$RD/ts/Alice-for-Bob.pnp-bundle.key" &&
    mv "$RD/ts"/Alice-for-Bob-*.pnp-bundle "$RD/b/AfB.pnp-bundle" && as b -q --to AfB.pnp-bundle --identity Bob.pnp-id -o "$RD/ts/a.pnp" hello 2>/dev/null
echo "native" >"$RD/ts/b.txt" && "$PNP" -q "$RD/ts/b.txt" && rm "$RD/ts/b.txt"
echo "to Bob" >"$RD/ts/z.txt"
# the list: .., a.pnp, Alice-for-Bob.pnp-bundle.key, AliceP.pnp-id, b.txt.pnp, b.txt.pnp.key, Bob-for-AliceP.pnp-bundle, z.txt
# b.txt.pnp: Enter, [Decrypt], Enter after; a.pnp: Enter, continue on the warning, Enter after; z.txt: R, Send, the bundle,
# no reply, the identity, automatic size, continue, the identity's passphrase, Enter after; quit
if [[ -n $SCAN ]]; then
    PNP_TEST_LAYER_SCAN=1 rtui "$RD/ts" "$RD/a/state" "q" # a session that only starts and quits
    check '! grep -q "scan (" "$T/tui.out"' "interactive: a session with no package sends the layers nothing"
    # the passphrase is held back until its prompt shows (a condition, polled): the prompt drops what was typed
    # ahead (TCSAFLUSH), as it should, before and after
    rm -f "$T/tui.out" "$T/keys.fifo" && mkfifo "$T/keys.fifo"
    { printf 'jjjj\r\r\ngj\rj\r\nGR\r\r\r\r\rj\r'
      for _ in $(seq 1200); do grep -q "Passphrase for the key" "$T/tui.out" 2>/dev/null && break; sleep 0.05; done
      printf '%s\r' "$(head -1 "$T/pass")"
      # and what comes after it until the package is written: the prompt drops what's left when it's done, too
      for _ in $(seq 1200); do grep -q "wrote z.txt.pnp" "$T/tui.out" 2>/dev/null && break; sleep 0.05; done
      printf '\nq'; } >"$T/keys.fifo" &
    (cd "$RD/ts" && TERM=xterm XDG_STATE_HOME="$RD/a/state" PNP_TEST_MEDIA="$RD/media" PNP_TEST_LAYER_SCAN=1 \
        timeout "$GUARD" script -fqec "$PNP" "$T/tui.out" <"$T/keys.fifo" >/dev/null 2>&1)
    wait
    tr -d '\r' <"$T/tui.out" | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' >"$T/tui.txt"
    check '[[ $(cat "$RD/ts/b.txt") == native && $(cat "$RD/ts/a") == "from Bob" && -f "$RD/ts/z.txt.pnp" ]] && scan_ok "$T/tui.txt" 16' \
        "interactive, one session: a Native decrypt, a package opened, an identity unlocked and a package sent; no layer process holds any of it"
fi

# a source failing mid-session: that send fails naming it, and the next says restart pnp
mkdir -p "$RD/tr" && cp "$RD/a/Alice.pnp-id" "$RD/tr/" && cp "$(bundle Bob Alice 2)" "$RD/tr/Bob-for-Alice.pnp-bundle" && echo x >"$RD/tr/z.txt"
(cd "$RD/tr" && printf 'GR\r\r\r\r\rj\r\nGR\r\r\r\r\rj\r\nq' | TERM=xterm XDG_STATE_HOME="$RD/a/state" PNP_TEST_MEDIA="$RD/media" \
    PNP_TEST_HWRNG="$T/rng-bad" timeout "$GUARD" script -qec "$PNP" "$T/tui.out" >/dev/null 2>&1)
check 'grep -q "failed a health test.*restart pnp" "$T/tui.out" && grep -q "the layer processes have stopped: restart pnp" "$T/tui.out" &&
       [[ ! -e "$RD/tr/z.txt.pnp" ]]' \
    "interactive: a source failing its health test in a worker fails that send, and the next one says restart pnp"
# a worker that can't be forked: that send fails, the next works
mkdir -p "$RD/tf" && cp "$RD/a/Alice.pnp-id" "$RD/tf/" && cp "$(bundle Bob Alice 2)" "$RD/tf/Bob-for-Alice.pnp-bundle" && echo x >"$RD/tf/z.txt"
(cd "$RD/tf" && printf 'GR\r\r\r\r\rj\r\nGR\r\r\r\r\rj\r\nq' | TERM=xterm XDG_STATE_HOME="$RD/a/state" PNP_TEST_MEDIA="$RD/media" \
    PNP_TEST_FORK_FAIL=outer:1 timeout "$GUARD" script -qec "$PNP" "$T/tui.out" >/dev/null 2>&1)
check 'grep -q "can.t start the outer layer.s worker process" "$T/tui.out" && [[ $(head -c 8 "$RD/tf/z.txt.pnp") == PNPRE003 ]] &&
       ! grep -q "restart pnp" "$T/tui.out"' \
    "interactive: a worker that can't be forked fails that send only; the next send in the session works"
# a layer that stops: the restart message, and the session goes on for Native files
mkdir -p "$RD/tc" && cp "$RD/a/Alice.pnp-id" "$RD/tc/" && cp "$(bundle Bob Alice 1)" "$RD/tc/Bob-for-Alice.pnp-bundle" && echo x >"$RD/tc/z.txt"
echo native >"$RD/tc/n.txt" && "$PNP" -q "$RD/tc/n.txt" && rm "$RD/tc/n.txt"
# the list: .., Alice.pnp-id, Bob-for-Alice.pnp-bundle, n.txt.pnp, n.txt.pnp.key, z.txt
(cd "$RD/tc" && printf 'GR\r\r\r\r\rj\r\ngjjj\r\r\nq' | TERM=xterm XDG_STATE_HOME="$RD/a/state" PNP_TEST_MEDIA="$RD/media" \
    PNP_TEST_LAYER_CRASH=outer:3 timeout "$GUARD" script -qec "$PNP" "$T/tui.out" >/dev/null 2>&1)
check 'grep -q "the outer layer.s process stopped (exit 9); nothing was written: restart pnp" "$T/tui.out" &&
       [[ ! -e "$RD/tc/z.txt.pnp" && $(cat "$RD/tc/n.txt") == native ]]' \
    "interactive: a layer that stops gives the restart message, and the session goes on decrypting Native files"
cd "$R" || exit 1
