# Changelog

What changed in each version of pnp, newest first.

## 0.1.2-alpha.3

Fixes from a code review of the whole program: one way to meet a group's kill threshold with a single signature,
two cases where single use didn't hold between processes, and two places the interactive mode trusted a file name.
No file format changes; the kill state files in a group folder are rewritten on first use.

- **A kill notice's signatures count only for the content they signed.** A notice arriving under the ID of one
  already held is merged only when its content is byte for byte the same; otherwise it's ignored and a note says
  so. The checks recorded for a notice are kept with a hash of what was checked, and dropped when that differs.
  Before, a member could put a notice of their own under another member's notice ID and have that member's
  already-counted signature make up the threshold for it. Notices naming a member the group doesn't have are
  refused by every reader (they could leave the group folder unreadable).
- **Two pnp processes on one cylinder take turns on a pool or a signing file** (a file lock held from reading the
  counter to writing it back). Before, two sends or two signatures started together could use the same pad range
  or the same signing slot.
- **Signatures made with a killed key set are refused**, with the kill named, whether detached or inside a kept
  message. A message's signature must also come from the message's own key set. Closed and replaced sets still
  verify while their verify keys are kept (the dispute period).
- **A courier record is accepted only from the member the courier was handed to.** A laptop that writes a record
  in another member's name is refused when the courier comes back, and the wizard names that laptop's owner
  instead of the member it impersonated.
- **PNP Remote's `--to` fences in every file's folder, however many there are**, and checks everything that could
  stop the send (files that don't fit `--size`, the layer processes gone) before a paired key is taken, so a
  refused send costs no key. Before, files in more than about a dozen different folders either failed to open
  after the key was already recorded as used (a key lost) or, with more, ran with the sandbox silently off.
- **The interactive mode cleans every file name it prints after leaving its screen**: the name of a remote
  package being decrypted and of a container a decoy key is made for. A received file whose name carried a
  terminal escape sequence could drive the terminal when opened.
- **A generated passphrase is cleared from the terminal's scroll-back too** (where the terminal honours it) once
  Enter is pressed, and the prompt says to run `clear` or close the terminal if it's still there a scroll up.
  It's written to the terminal straight from locked memory, so no copy sits in stdio's buffer.

## 0.1.2-alpha.2

PNP Remote's single-use keys hold when two decrypts run at once, and a key that couldn't be destroyed is reported
as a security problem. No file format changes.

- **Two `pnp -d` runs with the same private bundle take turns.** Each holds a lock on the bundle from reading a
  key's state until the key is destroyed. Before, two runs started together could both find a paired key unused and
  both decrypt a package with it. The second now waits ("waiting for another pnp to finish with ..."), then finds
  the key destroyed. `--verify` and drop keys take a shared lock.
- **A private bundle pnp can't write to is refused before decrypting**, because the key couldn't be destroyed
  afterwards. `--verify` still reads it.
- **A key that couldn't be destroyed after decrypting** (a failing drive, say) gets a `SECURITY WARNING`, shown even
  with `-q`: the plaintext is kept, the key is still in the private bundle, and single use no longer holds for it.
  Decrypting the package again with `-f` destroys it once the file can be written. The same warning shows in the
  interactive mode. Before, this was an ordinary warning that also hid any warning before it.
- **A key whose destruction was cut short** (slot zeroed, state byte not yet set) is reported as destroyed on the
  next decrypt, which finishes marking it. Before, it was reported as a damaged key or a wrong passphrase.

## 0.1.2-alpha.1

PNP Remote can keep its state on the code cylinder, so the trust travels with the keys and the computer's state
of it. Nothing changes without a cylinder, and no file format changes.

- **`--cylinder PATH`** (or `PNP_CYLINDER=PATH`) on any Remote command, and on `pnp -d` or `--verify` of a remote
  package: trusted identities, the keys you have sent with and the drop list live in `PATH/pnp-remote/` (`trusted/`,
  `spent/`, `drops`), not in `~/.local/state/pnp`. New private identities go to `pnp-remote/me/`, private bundles and
  drop bundles to `pnp-remote/bundles/`, and their public halves to the current folder. A bare name such as
  `--identity Alice` is found there, and so is the private bundle when decrypting.
- **The interactive mode** does the same with the code cylinder chosen on its screen: the Remote screen's pickers
  list the cylinder's identities and private bundles first, marked "(on the code cylinder)", and new ones go there.
- **The machine store and the cylinder's are never merged:** an identity trusted on the computer isn't trusted with a
  cylinder selected. Trust your correspondents again with the cylinder selected to move.
- The drop list names files on the cylinder relative to it, so drop keys whose time is over are destroyed wherever
  the drive is mounted, at the first run that names it.
- The command line remembers a cylinder by its filesystem UUID, as the interactive mode does, and warns loudly when
  a drive with a known name has another UUID.
- Anyone holding the unlocked drive can add a trusted identity: docs/threat-model.md (#8) says so. Never copy an old
  backup of `pnp-remote/` back: it would un-spend keys.

## 0.1.2-alpha.0

HQC-256 joins Remote v3's inner layer, beside FrodoKEM and ML-KEM. Bundles, drop bundles and packages change layout
(their magics stay the same): those made by 0.1.1-alpha.17 are refused with a message saying so, and only
0.1.1-alpha.17 reads them. Identities, fingerprints and signatures are unchanged. Correspondents make new bundles.

- **HQC-256** (Hamming Quasi-Cyclic, NIST's fifth post-quantum KEM, its security resting on decoding random
  quasi-cyclic codes): the inner layer no longer rests on lattices alone. Against a quantum attacker a package now
  needs lattices, Goppa codes and quasi-cyclic codes all broken. Written to the HQC team's specification of
  2026-10-12 (FIPS 207 isn't published yet; if it differs, the layout changes again) and checked against their
  reference implementation's 100 known-answer vectors and its Reed-Solomon vectors, including words with more errors
  than the code corrects. Its private key is the specification's 32-byte seed. Every HQC key in a bundle is checked
  to have its unused padding bits zero (the specification defines no key check; this one is pnp's own).
- **Sizes:** each key in a bundle is 1,390,265 bytes (+7,237), each slot in a private bundle 67,227 (+64), and a
  package's overhead 77,143 bytes (+14,421: HQC's ciphertext). Encrypting and decrypting take about 0.1 s more.
- For developers: `tests/hqc_vectors.py` turns the HQC team's vector files into `tests/hqc_vectors.h` (run by hand
  with the reference repository's path). The cross-check build takes HQC's secret from pnp's own code, as it does
  sntrup1277's: liboqs 0.16.0 has the specification's older 2025-08-22 version.

## 0.1.1-alpha.17

Remote v3 replaces Remote v2. Every Remote file changes: identities, bundles, drop bundles, packages and signatures
made by 0.1.1-alpha.16 and earlier are refused, with a message saying v2 was retired and that 0.1.1-alpha.16 reads
them. Make a new identity (`pnp --remote-identity`), have each correspondent check its fingerprint again, and make
new bundles.

- **sntrup1277 in the outer layer,** beside Classic McEliece: Streamlined NTRU Prime, a lattice over a field with no
  cyclotomic structure, hashing with SHA-512 only. Against a quantum attacker the outer layer now needs Goppa codes
  **and** NTRU Prime broken, and it is the first post-quantum KEM in pnp that doesn't use pnp's Keccak code, so a
  flaw there no longer removes every post-quantum KEM. The tests check that the outer layer's own code refers to no
  Keccak function, and test builds stop the outer layer if it calls Keccak anywhere but inside McEliece.
- **ML-DSA-87 in every signature,** beside SLH-DSA: against a quantum attacker a forgery now needs a lattice break as
  well as a hash-function break, and a bug in pnp's SLH-DSA alone is no longer enough.
- **The classical leg moves to P-384:** ECDSA P-384 (RFC 6979 nonces, hedged with fresh random bytes; only low-s
  signatures written or accepted) replaces Ed25519, and ECDH P-384 replaces X25519. The NSA's December 2026 advisory
  flags EdDSA and curves other than P-384 and P-521, and OpenSSH has just made ECDSA P-384 its default key type;
  neither gives a reason, and no attack on Curve25519 is known, but the classical leg is there to hold if a
  post-quantum part fails early, so it shouldn't be one the field is leaving. Every P-384 key pnp reads is checked
  to be a point on the curve in its one encoding.
- **Each part of a signature signs its own input,** labelled with the profile and the part's name, and every part
  signs the signer's fingerprint, so the signature itself binds all three public keys. All three parts must verify.
- **Sizes:** a public identity is 2,782 bytes (about 4.5 KB as text), a signature 34,515, each key in a bundle
  1,383,028, and a package's overhead 62,722 bytes. A short signed message is about 51 KB of text.
- **The interactive mode** lists retired Remote files (v1 and v2) as "Remote (retired)", and Enter on one names the
  last pnp that reads it.
- **Docs:** docs/remote.md and docs/remote-format.md describe v3; v2's design and layouts moved to docs/old/. A new
  example drop page for v3; the v2 one is kept, marked retired. HQC-256, the last part of the v3 design, waits on its
  final standard (TODO.md).
- For developers: `tests/run.sh build` checks the outer layer's object files with `nm`; `PNP_TEST_KECCAK_MUTATE`
  (test builds) puts a Keccak call on the outer path, which must stop the run; the cross-check build compares P-384,
  ML-DSA-87 and sntrup761 (pnp's sntrup code with the smaller parameters, which liboqs has) with OpenSSL and liboqs.

## 0.1.1-alpha.16

- **Fixed: in 0.1.1-alpha.15 both layer processes started with copies of the slot's private keys,** and of a locked
  bundle's key and the sender's identity keys: each was copied from pnp's main process after those were read, so the
  separation between the layers didn't hold. Now the layer processes are started at the very beginning of a run (and
  of every interactive session), before any key, passphrase or identity exists in pnp, and each layer does every
  package in a fresh worker process of its own, which wipes its keys and exits at the package's end: nothing one
  package leaves behind is there when the next is decoded. As a second line, the slot, a locked bundle's key and
  every private identity are now kept in memory that would be empty in any process copied from pnp later.
  docs/remote.md, "Two layers".
- **The layer processes stop cleanly:** every message to and from them carries a counter, so one read out of order
  stops the run instead of being taken for another; a layer that stops, answers wrongly, or whose random source fails
  its health test ends the layer processes for the rest of the run, and pnp says to restart it. Ctrl-C finishes the
  exchange in hand first.
- **Ed25519 signing leaves nothing of the key on the stack:** its helpers wipe their intermediate values and signing
  ends by zeroing the stack they used. A comparison of the stack after signatures with two keys found 1,191
  key-dependent bytes before, none now.
- **docs/remote-design.md is up to date on Classic McEliece:** the 2026 structural attacks (a quasipolynomial
  distinguisher reaching every NIST parameter set, and key-recovery estimates from about 2^90 to well above 2^130,
  heuristic and disputed, none run at full size) mean it is no longer the conservative anchor the design took it
  for. All four KEMs must still fall to read a package. Sources in docs/research.md.
- **"1 key", not "1 keys",** in what `--remote-keygen`, `--remote-drop` and `--retire-drop` say (and "1 package sent"
  when a one-key bundle is used up).
- **docs/remote.md says what "hard to trace" doesn't cover:** packages carry their bundle's ID and key number in the
  clear, so packages from one bundle can be linked and counted, and whoever has seen a paired bundle can tell who
  sent a package and to whom.
- For developers: a new test part, `tests/run.sh remote-layers`: each layer process scans its own memory for markers
  kept beside the main process's secrets (and must find one planted on purpose), runs fail with the layers started in
  0.1.1-alpha.15's order, and a comparison of runs with different keys under `setarch -R` finds no byte in the next
  package's processes that depends on the last package's key (and finds thousands when each layer does its packages
  in one process). Also: many packages back to back with one pair of layer processes, the counters wrapping, a worker
  that can't be started, a layer answering too much or out of step, a source failing, and Ctrl-C mid-package.

## 0.1.1-alpha.15

Remote packages change layout in this version: packages made by 0.1.1-alpha.14 and earlier are refused (with a
message saying so); identities, bundles, drop bundles and signatures are unchanged. Ask senders to send again.

- **Every Remote package is now in two layers, so one programming mistake can't expose it.** The four key
  encapsulations were independent mathematically, but all four secrets went through one combiner, one cipher and one
  integrity check: a single slip there (an input dropped or cut short) would have exposed every package, and
  packages would still have decrypted, so nothing would have shown it. Now FrodoKEM and ML-KEM key an inner layer
  (SHAKE256, ChaCha20, the one-time MAC) and Classic McEliece and X25519 an outer one (BLAKE2b throughout, no SHA-3),
  one inside the other. Reading a package still needs all four broken; a mistake in one layer's code now exposes
  that layer only. Packages are 16 bytes larger. docs/remote.md, "Two layers".
- **Each layer runs in its own process.** Its keys never exist in pnp's main process, and it can open no file:
  it holds only its two pipes (and the random source when encrypting), under a seccomp filter of its own. A memory
  bug in one layer, or in reading a package's contents, can't reach the other layer's key.
  This didn't hold: the layer processes started as copies of the main process and held its keys. Fixed in
  0.1.1-alpha.16.
- **An optional cross-check build:** `make xcheck` (after `tests/xcheck/liboqs.sh`) builds `pnp-xcheck`, which does
  all of Remote's cryptography a second time with liboqs and OpenSSL and stops if the two ever differ. It is never
  part of pnp or its package, which stay libc only. CI builds and tests it.
- **docs/threat-model.md has a new section, "One code base":** what pnp's layers share in code and what limits
  each, and why a pnp file on a LUKS drive is under two independent implementations.
- For developers: known-answer tests for both combiners, the outer keystream and keyed BLAKE2b, from hashlib
  (tests/remote_vectors.py); tests of the layer processes (PNP_TEST_LAYER_PROBE, PNP_TEST_LAYER_CRASH); the cross-check
  build's own suite (tests/xcheck/run.sh), which makes each comparison fail in turn. PNP Remote's tests, which
  were split between v1-era and v2-specific files, are one suite again, in five self-contained parts (tests/remote/:
  identities, packages, drop bundles, signatures, the interactive mode) with the duplicated checks dropped; the
  sanitizer run is split by part across five CI runners (`make sanitize SAN_PARTS="remote-pkg"`), so it takes as long
  as its slowest part rather than all of them.

## 0.1.1-alpha.14

Remote v2 changes its layouts in this version (v2 isn't final yet): identities stay as they were, but bundles, drop
bundles, packages and signatures made by earlier versions are refused. Make new bundles and drop bundles, and sign
again.

- **Signatures and fingerprints now survive a weakness in SHAKE256.** Ed25519 used to sign the same SHA3-512
  digest as SLH-DSA, and a fingerprint was SHAKE256 alone, so a flaw in that one hash family would have reached both
  halves of a signature. Now Ed25519 signs a SHA3-512 and a SHA-512 digest of the same bytes, and a fingerprint is a
  SHAKE256 half and a SHA-512 half (64 bytes). Forging a signature or matching a fingerprint then takes a break of
  both hash families. As written in docs/remote.md: "SHAKE256 weakened: hold while Ed25519 and SHA-512 hold".
  - **Fingerprints are twice as long:** 32 groups of hex digits, or 40 words, wherever pnp shows them, on cards,
    and with `--expect`. Every correspondent compares the new, longer fingerprint once. The first half is the old
    fingerprint, so identities you trusted before stay trusted.
- **A package's sealed header has a tag of its own,** checked before pnp reads anything in it. Before, a package
  changed in transit could give different errors depending on what was changed. Someone who could send the
  recipient altered copies and see the errors could have learned the sender's name, one byte at a time. Now every
  change to the sealed header gives the same error. Errors no longer repeat the name in a sealed header before its
  signature checks out.
- **Names are cleaned wherever they're shown.** `--fingerprint` and `--bundle-info` printed names from files as
  they were, so a name with terminal control characters could rewrite the lines around it, such as an owner's
  fingerprint. Those characters now show as `?`, as they already did everywhere else. `--remote-identity` refuses
  a new name with control characters, or one that isn't UTF-8 text.

## 0.1.1-alpha.13

- **Remote v1 is retired.** pnp no longer makes or reads Remote v1 files (identities, bundles, drop bundles,
  packages, signatures, signed messages and identities as text), nor the upgrade statements that carried a v1
  identity over to v2. Each is refused with a message saying v1 was retired and that pnp 0.1.1-alpha.12 and earlier
  read it; the interactive mode lists such a file as "Remote v1 (retired)". `--remote-format` and
  `--upgrade-identity` are refused the same way, and the remote screen's format and upgrade rows are gone.
  - Why: while pnp read both versions, a v1 file signed with the SLH-DSA key of someone trusted only as a v2
    identity was accepted on that key alone. Against a forged SLH-DSA signature, the case v2's Ed25519 half is there
    for, v1 was a way around it. Now every signature pnp accepts carries both halves.
  - If you have a v1 identity, make a new one (`pnp --remote-identity`) and have each correspondent check its
    fingerprint. A v1 identity left among your trusted identities is ignored and can be deleted.
  - v1's design and byte layouts stay described in docs/remote.md and docs/remote-format.md, and the v1 drop page
    stays on the site, marked retired.
- The same-name warning now compares whole fingerprints, so a second identity with a trusted one's name and
  SLH-DSA key but another Ed25519 key is flagged too.

## 0.1.1-alpha.12

- **Fixed: reading a text identity or signature could write one or two bytes past the end of a buffer.** When the
  base64 block left out its closing `=` padding, pnp decoded one or two bytes more than the block holds. Such text
  was always refused, but the write itself was out of bounds. Since 0.1.1-alpha.2 this affected `--trust -`,
  `--remote-verify` and anything else that reads the text form. pnp now refuses the text before decoding it. Found
  by the fuzzer; the input is kept in tests/fuzz/regress/.
- For developers: fixed a decoy test that failed about once in a hundred runs, when no gap was left that could hold
  its range.

## 0.1.1-alpha.11

- **PNP Remote v2, the new default: hard to trace, hard to fake, hard to break** (docs/remote.md, the formats in the
  new docs/remote-format.md).
  - Every key adds **X25519** to Classic McEliece, FrodoKEM and ML-KEM, and every signature is made with both
    **Ed25519** and SLH-DSA, both of which must verify. Against a classical attacker, a collapse of codes and
    lattices together, a flaw shared by pnp's three post-quantum implementations, a flaw in its SLH-DSA or a
    weakness of SHAKE256 is no longer enough. Against a quantum computer v2 is as strong as v1, no more.
  - **One package layout** for paired and drop packages (`PNPRE002`), with the sender's identity and signature
    **sealed inside**: an observer can't tell who sent a package, test a suspect's key against it, or tell a paired
    package from a drop package of the same size. The signature covers the encrypted container and is checked
    before anything is decrypted; a package from someone other than the bundle's intended sender is refused before
    its contents are read; nothing is written unless a second read matches the checked bytes. Paired packages can
    carry a reply bundle too (`--reply`).
  - **Fingerprints in words:** every fingerprint is shown in hex and as 20 words (the same 256 bits), and
    `--fingerprint --card` prints a block to publish. **`--trust --expect`** compares a fingerprint from a second
    source exactly. A new identity that borrows a trusted identity's name gets a loud warning.
  - **`--upgrade-identity`** makes a v1 identity v2 (same SLH-DSA key, a new Ed25519 key) and an upgrade statement
    that lets everyone who trusts the v1 identity trust the v2 one without a new check.
  - **Drop notices** (`--drop-notice`): a signed statement of the current drop bundle and the keys retired early,
    which `--to` reads and checks before sending.
  - v1 files stay readable; `--remote-format 1` still makes v1 identities, bundles and signatures. A package's
    version follows its bundle's.
  - The interactive mode does all of it: upgrade, drop notice, a v2/v1 row, a fingerprint from a second source when
    trusting, reply bundles on v2 bundles.
  - X25519, Ed25519 and SHA-512 are pnp's own (src/c25519.c, src/sha512.c), checked against RFC 7748's and RFC
    8032's examples and an independent implementation, with strict Ed25519 verification and the secret-dependent
    steps checked for conditional jumps.
- **Site:** the example drop page now shows Remote v2 (fingerprint in words, a drop notice pnp checks), made with
  real pnp output; the v1 example stays at
  [drop-example-v1.html](https://pnp.regulusarms.com/drop-example-v1.html).
- `--fingerprint` and `--bundle-info` now say which version a fingerprint is (`(v1 fingerprint)`, `(v2
  fingerprint)`) and add the words on a second line.
- For developers: faster tests and CI.
  - `make test` runs the suite's parts side by side (tests/run.sh; `tests/run.sh remote` runs one part), so it now
    takes about as long as its slowest part instead of the sum of all of them.
  - `make -j N analyze` and `make -j N fuzz-run` run in parallel too; each harness still gets its full
    `FUZZ_SECONDS`.
  - In CI, the sanitizer run is a job of its own, and every job picks whichever of Ubuntu's archive and Azure's
    mirror answers faster (.github/apt-mirror.sh).
  - Fixed tests that could fail about once in 256 runs: they wrote a fixed byte over a byte that could already hold
    that value.

## 0.1.1-alpha.10

- **pnp is now described as two experimental suites:** PNP Native, for a world where P = NP (information-theoretic),
  and PNP Remote, for a world where computational security is degrading over time (computationally secure only). The
  README, the install page, the package description and the man page say so; the threat model says which suite each
  promise belongs to.
- For developers: `tests/ci-local.sh` removes containers left from an earlier run before it starts, and all of its own
  when it ends, whether the run passes, fails or is interrupted.

## 0.1.1-alpha.9

- PNP Remote: reading a damaged private drop bundle with an out-of-range start date overflowed a date sum before the
  file was refused (undefined behaviour, found by fuzzing; the file was still refused). Its dates are now worked out
  only after the header passes its bounds checks, and in 64 bits.
- For developers: `tests/ci-local.sh` runs the whole CI workflow locally, each job in a fresh container.

## 0.1.1-alpha.8

- Build fix: the static-analysis step (cppcheck, scan-build) passes again; encrypting a container now checks its
  range count explicitly.

## 0.1.1-alpha.7

- **Hidden files** (`--hide H --hidden-key-out HKEY`, up to 8; docs/hidden.md): more files in the same container,
  each at its own random place with its own key. Every key looks like the file's own, and each range's offset is
  uniform whatever else the container holds, so whoever holds one key sees only random bytes where the others are.
  The container's size still comes from the file alone; hidden files must fit beside it (or give `--size`).
  `--shares`, `--key-form` and `--protect` apply to every key (each locked with its own salt).
- **Decoy keys** (`--decoy INNOCENT --key-out PATH FILE.pnp`): a key made later, from the container alone, that opens
  a range of it to an innocent file. It's distributed exactly like a real key. `--at OFFSET` places it,
  `--check-against KEY` keeps it clear of keys already shown, and it takes the container's modification time.
  Deniability, not immunity: the rules for using it are in docs/hidden.md.
- **Padded group messages** (`--send --pad`, or `--pad=SIZE`): the message file padded to the next power of two (at
  least 4 KiB) or to a size you choose, so its length doesn't give the content's away. Opt-in, since padding uses
  up pool pad. Members on older versions can't receive a padded message.
- `--verify` now says where a key's range is in its container (offset and length).
- In the interactive mode: a "Hidden files" row on the encrypt screen; `d` on a container makes a decoy key; when
  several keys are found for one container, the decrypt screen chooses among them and can name the output (it now
  starts on `[Decrypt]`); sending a group message asks whether to pad it.

## 0.1.1-alpha.6

- Build: the package build uses the Azure mirror too (alpha.4's change missed it, because that job installs its tools
  before the checkout).

## 0.1.1-alpha.5

- Tests: the interactive paste checks wait for the screen's byte count correctly (alpha.3's version never saw it
  and waited out every piece).

## 0.1.1-alpha.4

- Build: CI's Ubuntu containers install packages from GitHub's Azure mirror of the Ubuntu archive.

## 0.1.1-alpha.3

- A failed send with `--reply` cleans up its half-made reply bundle only when both its paths are known (found by
  clang's static analyser).
- Tests: the interactive paste checks send the paste in pieces, so they pass with the older script(1) on Ubuntu
  22.04.

## 0.1.1-alpha.2

- **Drop bundles** (PNP Remote, computationally secure only; docs/remote.md): let people who have never been in
  touch send you files without saying who they are.
  - `pnp --remote-drop N --identity MY.pnp-id` makes a drop bundle (`.pnp-drop`, to publish, and its `.key`): `N`
    keys, one per period (`--days`, default 7, from `--start`). Everyone sending in a period uses that period's key,
    so a drop key gives up forward secrecy for its lifetime; its private half is destroyed `--grace` days (default
    7) after its days end, at the first pnp run after that, or now with `--retire-drop FILE.key [--keys N|N-M]`.
  - `pnp --to DROP.pnp-drop FILE...` sends with today's key. With no `--identity`, the package is signed by a new
    identity made for it, kept beside the package (to show later that you sent it) unless `--forget-identity`.
    `--reply N` puts a reply bundle inside, so the owner can answer without learning who you are.
  - Drop packages (`PNPRA001`/`002`) carry the sender's identity and signature inside the encryption: nothing in the
    clear names the sender. `pnp -d` checks the tag, then the signature, and writes the file, the sender's public
    identity and any reply bundle; it names a trusted signer, or shows an unknown one's fingerprint.
  - In the interactive mode (`R`): make a drop bundle, retire drop keys, send with a drop bundle (choosing whom to
    sign as and whether to include a reply bundle); Enter on a drop package decrypts it.
- **Fixed:** in the interactive mode, Enter on a remote package holding several files (`PNPRC002`) now decrypts it
  (it was listed as an unknown file). `-q` now quiets a remote decrypt's notes, as it does elsewhere.
- **Several files in one remote package:** `pnp --to BUNDLE --identity MY.pnp-id A B C` puts them all in one
  package (`A+2.pnp`, or `-o`), using one key; their names and sizes are inside, encrypted (format PNPRC002).
  `pnp -d` makes a new folder named after the package, placed only after every check passes (an existing folder is
  refused, or with `-f` moved aside, never deleted). One file makes the same package as before. In the interactive
  mode, select files with Space, then `R`, Send.
- **PNP Remote signatures** (computationally secure only, like all of PNP Remote; docs/remote.md):
  - `--remote-sign FILE --identity MY.pnp-id`: a detached signature, `FILE.pnp-rsig`.
  - `--remote-sign FILE --text`: a **signed message** as text, to paste into mail, chat or a document (about
    41 KB: hash-based signatures are large). Line endings and trailing blanks changed on the way don't break it.
  - `--remote-verify`: checks a `.pnp-rsig` against its file, or a signed message (from a file or pasted with `-`)
    and prints the message. Only signatures from identities you trust check out.
  - `--export-identity ID`: your public identity as a few lines of text to share. `--trust -` takes it pasted;
    `--trust`, `--fingerprint` and `--remote-keygen --for` take the saved text too.
  - In the interactive mode (`R`): sign the file under the cursor, **write a message and sign it**, check a pasted
    signed message, trust a pasted identity, share your identity as text. Signed messages and identities can be
    copied to the terminal's clipboard (`c`, where the terminal allows it), saved (`w`) or shown to select (`p`).
    Enter on a signature or signed message checks it.
- **Site:** [an example drop page](https://pnp.regulusarms.com/drop-example.html): how a journalist's disclosure
  page could look with drop bundles (identity, current drop bundle, signed drop statement).

## 0.1.1-alpha.1

- PNP Remote: an identity or key bundle whose name contains a zero byte is now refused as damaged. Before, such a
  file could show up with an empty or shortened name (found by fuzzing).

## 0.1.1-alpha.0

- **PNP Remote, for people who can't meet** (docs/remote.md): a separate, explicitly weaker mode, **computationally
  secure only** and never part of the P = NP claim. Every remote encrypt and decrypt prints a warning that an
  adversary may keep a package and decrypt it in the future; the interactive mode shows it as a flashing screen
  whose default is "No, go back".
  - `--remote-identity NAME`: an identity (SLH-DSA-SHAKE-256s, hash-based signatures) and its 256-bit fingerprint.
  - `--trust FILE.pnp-id.pub`: trusts an identity only after you compare its fingerprint and type yes.
  - `--remote-keygen N --identity MY.pnp-id --for THEIR.pnp-id.pub`: a bundle of N single-use keys for one
    correspondent, each Classic McEliece 8192128 + FrodoKEM-1344 + ML-KEM-1024 combined. Expires after a year
    (`--expires DAYS`, `--indefinite`).
  - `--to BUNDLE --identity MY.pnp-id FILE`: a signed remote package that hides the file's size like a container;
    `pnp -d` checks the signature, decrypts and destroys the key's slot. `--bundle-info`, `--fingerprint`.
  - `--protect` locks private identities and bundles with a passphrase.
  - In the interactive mode: `R` for the remote screen; Enter on remote packages, identities and bundles.
- All five primitives are pnp's own (C, libc only) and match OpenSSL 3.5 and liboqs 0.16 byte for byte on the test
  vectors (tests/test_pq.c).

## 0.1.0-alpha.16

- The package check expects a format 003 key (`PNPKP003`) from `--protect`, now that containers are the
  default (0.1.0-alpha.15's package builds failed that check; pnp itself is unchanged).

## 0.1.0-alpha.15

- **Containers (format 003), now the default.** The ciphertext no longer has the file's length: it's a container
  of random-looking bytes, by default the next power of two that holds the file (at least 1 MiB), with the
  encrypted file at a random place inside it and noise from the hardware random sources everywhere else. Without
  the key, it reveals only which size bucket the file falls in. The key holds where the file is (its range),
  the integrity check's key, and the pad; the integrity check covers the range's place too, and the stored tag is
  encrypted so it looks like the noise around it. Details in docs/format.md.
- **`--size N`** chooses the container's size exactly (with K, M, G, T); the same size for every file hides even
  the bucket.
- **`--key-form padded`** makes the key as long as the container, so its size doesn't give the file's length away
  either. The default short form is as long as the file plus 88 bytes. Decrypting tells them apart by itself.
- **`--format 2`** still writes the older format (as long as the file plus 40 bytes, with a note that it doesn't
  hide the length), for comparison. Decrypting reads formats 003, 002 and 001.
- **Interactive mode:** the encrypt screen has Format, Container size and Key form rows.
- `pnp --info` describes containers and range keys.

## 0.1.0-alpha.14

- **Pairs and groups, crash safety:** when a seal or message reserves its pad, the pool's next locator and next
  offset are now saved in one write. Before, they were two writes, and a crash between them could leave the pool
  with the new locator but the old offset. That never gave out pad twice (nothing from the reserved pad is read
  or sent until it's saved), but it wasted a locator and left the pool's header inconsistent. The crash tests now
  stop pnp on both sides of that write and check the header after each one.

## 0.1.0-alpha.13

- **Documentation brought up to date:**
  - re-meetings (`pnp --meet ... --from GROUP-FOLDER`) are now described in docs/group.md, the man page and the
    README, including how earlier generations are retired;
  - group folder names after a re-meeting (`pnp-group-<ID>-g2`, ...) in docs/format.md and
    docs/code-cylinder.md;
  - `--courier-check` added to the README's options;
  - docs/constant-time.md says its review predates pairs and groups, and TODO.md's audit item now includes the
    group code.

## 0.1.0-alpha.12

- **Tests:** three checks that damage a file to make sure the damage is caught now flip a bit instead of writing
  a fixed byte. The fixed byte was already there about once in 256 runs, so the file didn't change and the check
  failed at random. pnp itself is unchanged.

## 0.1.0-alpha.11

- **Interactive mode, pairs and groups screen:** choosing "Start or join a meeting", "Import a meeting" or "Check a
  new drive" with no pnp drives plugged in now says so on the screen, and explains how to prepare a drive. Before,
  the message was hidden and the choice seemed to do nothing. The menu also stays on the item you chose.

## 0.1.0-alpha.10

- **pnp is now described as what it has become:** an experimental information-theoretic cryptography and
  communications suite, designed for a world beyond computational security. In it:
  - physical meetings replace public-key exchanges;
  - code cylinders replace key stores;
  - finite signing material replaces reusable signatures;
  - trusted groups replace a public-key infrastructure;
  - kill notices replace revocation;
  - randomness is a finite resource that's generated, carried, protected and used up.
- **Courier drives: external spinning hard disks are now preferred** over USB sticks. A spinning disk overwrites
  in place, so the overwrite between visits really removes the previous member's data. Flash keeps old copies
  through wear levelling, which widens the meeting's custody assumption. `pnp-courier-setup` says when a drive is
  flash. On-screen text says "drive" instead of "stick".
- **The docs state guarantees as bounds and assumptions,** not absolutes:
  - a forgery's probability per attempt, and what it depends on;
  - secrecy as long as the pad is truly random, used once and kept secret;
  - surviving a power cut as a design objective until real power-loss testing is done (only kills are tested
    so far).

- **Pairs and groups in the interactive mode.** In `pnp` alone:
  - **`s` on a file** seals it, signs it, or sends it to a member (or everyone), signed or not.
  - **Enter on a seal, a signature, a kept signed message or a group message** checks it or receives it. Enter on
    a kill notice offers to add your signature.
  - **`p`** lists your groups and walks you through a meeting: pick your self drive and courier from the pnp drives
    plugged in, and the wizard guides each step. It also imports a meeting at home and checks a new drive. Per
    group it shows info, makes a kill notice, leaves, or starts a re-meeting.

  Each action runs the same command as the command line, with the same checks.

## 0.1.0-alpha.9

- **Pairs and groups (new).** People who meet in person can now authenticate files and send each other
  encrypted messages afterwards, still secure even if P = NP ([docs/group.md](docs/group.md)):
  - **Seals, for two people** (`pnp --seal FILE --to NAME`, `pnp --check-seal FILE`): anyone else's forgery
    succeeds with probability at most about 2^-90 for a 1 TiB file.
    A seal proves nothing to anyone outside the pair, so it's deniable, and pnp says so.
  - **Signatures, for groups of 3 or more** (`pnp --sign FILE`, `pnp --verify-sig FILE`): every other member can
    check them, and they can be passed on to another member. Forging one, or denying one later, succeeds with
    probability at most 2^-64 each, if no more members cheat than the group tolerates.
    Built on an unconditionally secure scheme from universal hashing (Amiri, Abidin, Wallden and Andersson, ACNS
    2018). It relies on an honest majority and a fixed group instead of hard problems.
  - **Messages** (`pnp --send FILE --to NAME`, `pnp --receive FILE.pnp`): one-time-pad encrypted, optionally
    signed. Their headers name no group, pair or period, and the pad is wiped as it's used.
  - **Key sets with validity windows** (a week to a year, or no limit), **kill notices** for stolen keys (two
    members to kill, one to warn; either person in a pair), **leaving a group**, and **`pnp --info`**.
  - **Meetings** use courier sticks in a raw format (no filesystem), so a code cylinder never goes into anyone
    else's laptop.

## 0.1.0-alpha.7

- **A new page on the website: [if P = NP](https://pnp.regulusarms.com/p-np.html).** Pick how good a P = NP
  algorithm is and how many GPU racks an attacker has, and see how long a key locked with `--protect` would hold
  out at each memory setting. The install page links to it.
- **The docs say plainly who `--protect` and an encrypted key drive stop:** common criminals, not a state with
  real resources. If P = NP, the lock's ChaCha20 key can be searched directly, so the memory setting doesn't
  help; physical custody and `--shares` do. The key drive guide now sets the drive up with LUKS encryption.

## 0.1.0-alpha.6

- **`pnp --verify FILE.pnp`** checks a ciphertext against its key or shares (that they belong together, their
  sizes, and the integrity check over every byte) without writing anything. For checking archives now and then.
- **A sandbox.** pnp can never open a network connection or run another program, and once a command-line run has
  its files open, it can only touch the folders its outputs go to (seccomp and Landlock). `-v` says what the
  kernel allowed.
- **`--strict`** refuses to run when pad, file or passphrase bytes can't be locked in memory, instead of only
  warning. More is locked now: the interactive mode's passphrases, short-lived secrets on the stack, and the
  passphrase hashes' memory when the limit allows.
- **Leftovers of an interrupted run are pointed out.** If a crash, a kill or a power cut left hidden part files or
  moved-aside old files in a folder, the next run there lists them and says what to do
  ([docs/recovery.md](docs/recovery.md)).
- **The interactive mode notices a swapped key drive**: it remembers the drives it wrote keys to by filesystem
  UUID, and warns when another drive with the same name (KEYS) shows up.
- **The integrity check runs in constant time**: its arithmetic had branches that depended on the key and the file
  ([docs/constant-time.md](docs/constant-time.md)).
- Fixed: a long run of digits in a terminal key sequence overflowed a counter in the interactive mode.
- Fixed: when keys went to another folder, the leftovers note listed them under the ciphertext's folder.
- **Releases can be checked**: the .deb is reproducible (rebuild it from the source and compare,
  [docs/reproducible.md](docs/reproducible.md)), and GitHub releases carry signed `SHA256SUMS` and the build's
  tool versions.
- Built with stronger hardening: `_FORTIFY_SOURCE=3`, control-flow protection (CET), and zeroed local variables.
- Behind the scenes: every parser of untrusted input is fuzzed in CI, three static analysers check the code, and
  tests kill pnp at every step of saving to check that nothing is lost.
- New documents: a threat model ([docs/threat-model.md](docs/threat-model.md)), NIST SP 800-90B measurements of
  real hardware sources ([docs/entropy.md](docs/entropy.md)), and [SECURITY.md](SECURITY.md) for reporting a
  vulnerability privately.
- The interactive mode lets you choose how many words a generated passphrase has (5 to 20, 7 by default), as
  `--gen-passphrase=WORDS` already did. The help and man page say what each length is worth: 10 words is about
  128 bits, 20 about 256, as strong as the key the lock ends in.

## 0.1.0-alpha.5

- **A progress line** for every file encrypted or decrypted (how far, how fast, how long is left), and for the
  passphrase hashing of `--protect`. Shown only on a terminal, never in logs or pipes, and not with `-q`.
- **Replacing files with `-f` can no longer lose an old key.** The files being replaced are moved aside and deleted
  only once every new file is in place; if saving one fails, the old ones are put back.
- pnp now warns when it runs in a virtual machine (whose host can read the pad and choose what the hardware
  sources return), and when it can't keep its buffers out of swap.
- Fixed: the hardware random sources were left open after each file, so the interactive mode leaked a file
  descriptor per file encrypted.
- The README has a new section, "What the guarantee rests on", and says plainly that health tests catch failing
  sources but can't prove one is random.

## 0.1.0-alpha.4

- **`--protect` locks the key with a passphrase**, so a stolen key file alone isn't enough. Every passphrase guess
  costs about a gigabyte of memory and several seconds (two memory-hard password hashes, Balloon then Argon2id; the
  key is then encrypted with ChaCha20). This layer is only computationally secure, unlike the rest of pnp: it slows
  down a thief, it isn't part of the P = NP guarantee. `--kdf-memory` chooses the memory, and
  `--passphrase-file` reads the passphrase from a file for scripts. Works with `--shares` and `--key-out`.
  Argon2id uses every CPU core, so large settings stay quick (50 GiB in about 30 seconds on 32 cores), and pnp
  checks there's enough free memory before it starts instead of swapping for hours.
- **An interactive mode: type `pnp` on its own.** A file browser for the current folder: select files, and pnp
  shows exactly what it will write and where (the ciphertext here, the key on your code cylinder) before
  encrypting, or which key on which drive it will use before decrypting. It finds the key drive by itself (a
  drive labelled `KEYS` is preferred), matches each file to its key even if renamed, finds shares spread over
  several drives, and walks through shares and passphrase locks.
- File names are shown safely everywhere: a name containing terminal control codes can't affect the terminal.
- **`--gen-passphrase` prints a strong random passphrase**: 7 words (about 90 bits) from the EFF's word list,
  chosen with the same hardware randomness as the pad.
- The README, the manual and the key drive guide now say plainly that how you physically store your keys is the
  weakest link in pnp.

## 0.1.0-alpha.3

- **`--key-out PATH` writes the key straight to another folder** (a USB stick, say) or file name, instead of beside
  the ciphertext. The key never touches the computer's own disk, where a deleted file may stay recoverable on an
  SSD.
- **`--shares N` splits the key into N shares** (2 to 16), each one useless alone, all of them needed to decrypt.
  Like the one-time pad itself, this holds against any amount of computing power. Decrypting finds
  `FILE.pnp.key.1`, `.2`… by itself, or takes `-k` once per share, and refuses an incomplete set.
- **Tampering and damage are detected.** Each encryption gets a one-time MAC (an information-theoretic integrity
  check, so it holds even if P = NP, unlike HMAC or a hash). If the ciphertext or the key has changed by even one
  bit, decrypting fails and writes nothing. The file format is now version 002; files from older versions still
  decrypt, with a note that they have no integrity check.
- The README has a new section, "Keeping your keys".

## 0.1.0-alpha.2

- **The README has the complete install guide.** Adding the repository, checking its key, installing, joining the
  `pnp` group, updating and removing pnp are all there, so there's no need to visit the website.
- Documentation-only changes no longer start a build.

## 0.1.0-alpha.1 (2026-11-26)

- First version: one-time pad encryption and decryption of any file, with the pad made from hardware random
  sources (`/dev/hwrng` and RDSEED, health-tested, combined with `getrandom()`). pnp refuses to encrypt without a
  hardware source. Packaged as one .deb for Debian 12+ and Ubuntu 22.04+, with a udev rule letting the `pnp` group
  read `/dev/hwrng`.
