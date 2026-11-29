# Hidden files and decoy keys

A pnp ciphertext is a **container**: bytes that look uniformly random, with the file at a random place (a
**range**) inside them and hardware noise everywhere else ([format.md](format.md)). Each key opens one range and
says nothing about the rest. Two features build on that:

- **Hidden files** (`--hide`): more files in the same container, put there when it's made, each at its own random
  place with its own independent key. Whoever holds one key sees only random bytes where the others are.
- **Decoy keys** (`--decoy`): a key made later, from the container alone, that opens some range of it to an innocent
  file of your choice. A decoy key is distributed exactly like a real one, so nobody can prove from the bytes that it
  isn't.

Both are for **coercion**: someone who has the container and can make you hand over "the key". They give you
**deniability, not immunity**. Nothing in the bytes proves another key exists, but once it's known that pnp can do
this, someone may assume there's more and keep demanding. What's ruled out is proof, not suspicion.

Like the rest of pnp's own format, this is information-theoretic: it holds against any amount of computing power,
P = NP included, as long as the pads and the noise are truly random, used once and kept secret.

## Hidden files

```
pnp holiday.mp4 --hide notes.txt --hidden-key-out /media/you/SECRET/notes.key \
                --hide plan.pdf  --hidden-key-out /media/you/SECRET/plan.key
```

This writes `holiday.mp4.pnp` and `holiday.mp4.pnp.key` as usual, plus a key for each hidden file at the name you
gave. Every key has the same header and ID as the file's own key: pnp can't tell them apart, and neither can anyone
else. Decrypting a hidden file is ordinary decrypting with its key:

```
pnp -d -k /media/you/SECRET/notes.key -o notes.txt holiday.mp4.pnp
```

(Without `-o`, the output is the container's name without `.pnp`, `holiday.mp4`, like any other key: name the
output, or pnp refuses to replace the file that's there.)

- **The container's size comes from the file alone** (`holiday.mp4`, the positional file): the next power of two
  that holds it, at least 1 MiB, or `--size`. The hidden files must fit in the room left beside it; if they don't,
  pnp says how much room there is and writes nothing. So a container with hidden files is the same size as one
  without: a 2.6 MiB video in a 4 MiB container is what every plain encryption of it looks like. Give a larger
  `--size` to make room (a size that isn't a power of two says only that `--size` was used).
- **Every hidden file needs its own `--hidden-key-out`,** a file name (not a folder): pnp never chooses a hidden
  key's name or puts it beside the container. Nothing in a key says what it opens, so the name you give is all
  you'll have to go on.
- **`--shares`, `--key-form` and `--protect` apply to every key in the run.** With `--shares N`, each hidden key is
  written as `HKEY.1` … `HKEY.N`. With `--protect`, every key is locked with the same passphrase, each with its own
  salt (so their keystreams are unrelated). A passphrase you might be made to give up for the file's own key also
  opens the hidden keys' locks, so the hidden keys' real protection is where you keep them.
- **Up to 8 hidden files** per container, all at encryption time. pnp has no way to add a file to an existing
  container, and won't get one: an old backup of the container compared with the new one would show exactly which
  bytes changed.

### Placement

Each range's offset is exactly uniform on the circle of the container's bytes, whatever other ranges are there.
That's what the distribution "draw every offset uniformly, redraw all of them until no two ranges overlap" gives,
because turning the circle doesn't change it. Redrawing could take very long when there's little room to spare, so
pnp samples the same distribution directly. With k ranges and F free bytes, every layout is exactly one choice of:

1. the first range's offset (uniform on 0 … n − 1),
2. the order of the other ranges round the circle (uniform, Fisher-Yates),
3. the free bytes after each range: k gaps of zero or more summing to F, drawn by placing k − 1 "bars" at distinct
   uniform places among F + k − 1 ("stars and bars").

Each of these is drawn from the hardware sources, with no modulo bias. So holding one key tells you nothing about
whether the container holds anything else: a container with one range and a container with five look the same
from any one key. tests/hidden.sh checks the offsets and the gap statistically over 300 layouts.

## Decoy keys

```
pnp --decoy shopping-list.txt --key-out /media/you/KEYS/ holiday.mp4.pnp
pnp --decoy diary-2024.txt --at 3623179 --check-against holiday.mp4.pnp.key --key-out decoy.key holiday.mp4.pnp
```

A decoy key opens a range of the container, as long as the innocent file, to that file's contents. It can be made
at any time, on any computer, from the container alone: no real key is read, and the container isn't changed.
`pnp -d -k decoy.key holiday.mp4.pnp` then writes the innocent file, after the integrity check passes like any
other.

- **Where:** a random place, like a real range, or `--at OFFSET`. To explain a hidden file's region, put the decoy
  over it: `pnp --verify -k HIDDEN.key FILE.pnp` prints where a key's range is (its offset and length).
- **`--check-against KEY`** (once per key): keys you've already shown, which the decoy mustn't overlap. With `--at`,
  an overlap is refused; at a random place, pnp keeps clear of them. Give whole keys without a passphrase lock (the
  ones you've handed over).
- **`--key-out` is required.** `FILE.pnp.key` is usually the real key; pnp never replaces a key of the same
  container, even with `-f`.
- **A plausibility note:** a power-of-two container larger than 1 MiB is what an automatic encryption of a file in
  that bucket makes. If neither the decoy nor any key given to `--check-against` is large enough to explain the
  container's size, pnp says so.
- **Timestamps:** a key made today would carry today's date. pnp gives the decoy key the container's modification
  and access times; its change time (ctime) can't be set by a program.
- `--shares`, `--key-form padded` and `--protect` work as when encrypting.

### Why a decoy can't be told from a real key

For a range [offset, offset + L + 16) of the container, holding C (L bytes) and then T (16 bytes), and an innocent
file M′ of L bytes, the decoy key is:

- pad P′ = C XOR M′,
- a fresh MAC key (k′, s′) from the hardware sources,
- tag pad = T XOR t′, where t′ is the MAC of ID ‖ offset ‖ L ‖ M′ under (k′, s′).

It decrypts the range to M′, and the tag checks. Now compare its distribution with a real key's. Over a real range,
C is the file XOR a uniform pad and T is the tag XOR a uniform tag pad: both uniform. Over noise, they're noise:
uniform too. So P′ is uniform, k′ and s′ are fresh and uniform, and the tag pad is uniform and independent of
them, because T is. Container and decoy key together are distributed exactly as an honest encryption of M′ at that
range would be. No test, of any computing power, tells them apart, given that pads and noise are truly random
(pnp's usual assumption) and M′ itself is plausible. The MAC is the ordinary one-time MAC (Wegman and Carter,
[research.md](research.md)): the argument rests on s, the tag pad and the pad being uniform and used once.

## Rules for using them

1. **Keys you reveal must never overlap each other.** Real ranges never overlap, so two revealed keys over the same
   bytes prove one of them is a decoy, even if they're revealed years apart. `--check-against` enforces this for
   the keys you give it; pnp can't see keys you don't.
2. **Never keep a decoy with the real key of the bytes it covers.** Together, P XOR P′ = M XOR M′: the innocent file
   gives the real one away. Two decoys over one region reveal only innocent XOR innocent, and a decoy over pure
   noise reveals nothing, even next to real keys.
3. **Make the totals plausible.** A decoy's length should look natural, and what you reveal shouldn't leave the
   container's size unexplained (pnp's note helps).
4. **Never add to an existing container** (there's no command for it): old backups would show what changed. Decoys
   only add keys, so they're safe at any time.
5. **Custody:** the file's own key kept as usual; hidden keys on a second, more secret drive, ideally as shares
   with different custodians; decoys where coercion would find them first.
6. **Groups and signatures:** a group signature ([group.md](group.md)) is evidence by design, the opposite of
   deniability. A signed message can't be explained away with a decoy; an unsigned one is deniable.
7. **Metadata outside pnp's bytes:** file names, a key's change time, a filesystem journal, a backup's history.
   pnp controls only what it writes.

## In the interactive mode

- **Hidden files:** on the encrypt screen for one file, the "Hidden files" row adds one: choose the file, the drive
  for its key (another drive than the code cylinder is offered first) and the key's name. Each appears below it;
  Enter on one removes it. "Will write" lists every key.
- **Decoy keys:** `d` on a `.pnp` container asks for the innocent file, then shows the decoy screen: where (anywhere,
  or an offset typed), the container's keys found on your drives with "Already shown?" for each (the
  `--check-against` list), and where the key goes, shares, lock and key form as on the encrypt screen.
- **Several keys for one container:** the browser says how many it found; the decrypt screen has a "Key for" row to
  choose among them, and a "Write to" row to name the output (a hidden file would otherwise be written under the
  container's own file name). Shares are told apart by their names (`NAME.1`, `NAME.2`…), since their headers are
  alike.
