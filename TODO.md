# To do

Planned work for pnp, roughly in priority order.

## Hardening

pnp's design is as strong as cryptography gets. These items are about the implementation: what turns a careful
young program into a hardened one.

- [ ] **An independent security audit** of rng.c, mac.c, kdf.c/protect.c, fileio.c and tui.c's terminal handling,
  by someone who didn't write them, together with format.c (every header parsed), keys.c (terminal input) and
  sandbox.c (the seccomp filter and Landlock rules), and the pairs and groups code (uss.c, gmsg.c, meeting.c,
  courier.c, kill.c, group.c), including a constant-time review of uss.c, and main.c's placement of hidden ranges
  and decoy keys (docs/hidden.md). docs/threat-model.md and
  docs/constant-time.md are the starting points.
- [ ] **Power-cut testing of the commit sequence.** Simulate a real power cut (dm-log-writes or dm-flakey, needs
  root), which would also check that the fsyncs are in the right places. Kills at every write are already
  tested.
- [ ] **Entropy measurements on more machines,** especially Intel CPUs and a USB TRNG (docs/entropy.md has the
  method).

## Pairs and groups

The first version is in 0.1.0-alpha.9 ([docs/group.md](docs/group.md)). Still to come:

- [ ] **A group pool:** one pad shared by the whole group, so a message to everyone is one ciphertext instead of one
  per member. Messages on it would always be signed, since every member could make its MAC.
- [ ] **Top-ups without meeting again:** new key sets sent over the pairwise pools (each uses as much pad as it
  carries).
- [ ] **Strict courier mode in the wizard:** one courier per pair, kept for good, for groups that won't rely on the
  overwritten-courier assumption.
- [ ] **Telling a member who missed a re-meeting** that a newer generation exists, when something from it arrives.

## PNP Remote

PNP Remote, the computational suite for people who can't meet, is in 0.1.1-alpha.0, with signatures, drop bundles and
packages holding several files since 0.1.1-alpha.2, and Remote v2 (X25519 and Ed25519 added, the sender sealed
inside every package, fingerprints in words, `--expect`, drop notices) since 0.1.1-alpha.11, the only version since
Remote v1 was retired in 0.1.1-alpha.13 ([docs/remote.md](docs/remote.md)), and packages in two layers, each in its
own process, with an optional cross-check build, since 0.1.1-alpha.15 (the processes started before any secret
exists, a worker per package, since 0.1.1-alpha.16), and Remote v3 (sntrup1277, ML-DSA-87, P-384; v2 retired) since
0.1.1-alpha.17, with HQC-256 in its inner layer since 0.1.2-alpha.0. Still to come:

- [ ] **HQC-256 against FIPS 207** once NIST publishes it: pnp follows the HQC team's specification of 2026-10-12
  and their reference implementation (one domain byte where the two differ); if the standard differs, Remote's
  layout changes again.
- [ ] **Keep the private bundle's keys out of the main process too:** today it reads a slot (and unlocks it, for a
  locked bundle) before handing each layer its two private keys and wiping its copy (the layer processes, started
  before that, no longer get a copy: 0.1.1-alpha.16). Each layer process could read its own part of the slot, with a
  key of its own for locked bundles, so no single process ever holds all five.
- [ ] **A random tag for each key instead of the bundle ID in the clear:** every package carries its bundle's ID and
  key number, so packages from one bundle can be linked and counted, and anyone who has seen a paired bundle can tell
  who sent a package and to whom (docs/remote.md says so). A tag per key, known only to the bundle's two sides, would
  take that away; it changes the package and bundle layouts.
- [ ] **Pin the CSfC sources:** the NSA documents behind the two-layer reasoning were seen only in search excerpts
  (docs/research.md); read them in full and cite titles, versions and wording.
- [ ] **An experimental profile:** oversized, non-standard parameters (larger FrodoKEM and Classic McEliece
  instances), clearly labelled as having no validated security estimate.
- [ ] **A reference decryptor and composition test vectors for Remote:** a short script, written from
  docs/remote-format.md alone with independent libraries, that checks a bundle's signature and decrypts a package,
  so that anything the format document leaves out shows up; and a small fixed-randomness bundle and package
  published with their hashes.
- [ ] **One table of every magic pnp writes or reads**, across Native, shares, protected keys, pairs and groups,
  couriers, kill notices and Remote (Remote's is in docs/remote-format.md).
- [ ] **Edge-case vectors for ECDSA and ECDH P-384 and ML-DSA-87** from Project Wycheproof, beside the
  cross-checked ones; and sntrup1277's own known answers from its designers' reference code (today it is checked at
  sntrup761 against liboqs, the same code with smaller parameters).
- [ ] **Endorsements (later):** an organisation's identity vouching for its members' identities, so that one
  widely published fingerprint (a newspaper's, printed in every issue) lets a source check its journalists. pnp
  would always say whose word it is taking.
- [ ] **Re-reading the standards against the code:** FIPS 202, 203, 204, 205, 180-4 and 186-5, SP 800-186 and
  800-56A, SEC 1, RFC 6979, and the FrodoKEM, Classic McEliece and NTRU Prime specifications, line by line (today the code agrees byte for byte with OpenSSL,
  liboqs and the `cryptography` package on test vectors).
- [ ] **Constant-time checks for the new code:** the compiler check that guards the MAC (docs/constant-time.md),
  extended to FrodoKEM's sampler and rejection mask, ML-KEM's reduction and selection, Classic McEliece's
  decoder, ML-DSA's reductions and hints, sntrup1277's reductions, sort, inversions and decapsulation's choice, and
  P-384's field arithmetic, table scan and RFC 6979 nonce (docs/constant-time.md says what each is written to do);
  and a measurement of what P-384 signing leaves on the stack, as was done for Ed25519.
- [ ] **The independent audit** to cover src/keccak.c, slhdsa.c, mldsa.c, frodo.c, mlkem.c, mceliece.c, sntrup.c,
  sha512.c, p384.c, words.c, remote.c, rlayer.c, rlayer_outer.c, rcli.c and rsign.c.

## Interactive mode

- [ ] **Remote identities and bundles on the code cylinder:** when a code cylinder is chosen, the Remote screen
  (R) should list the identities and private bundles kept on it, not only those in the current folder, when signing,
  sharing, making bundles or drop notices, or choosing whom to send as. Identities and keys on the cylinder show in
  green, those in the current folder in yellow. New private identities and bundles should be offered the cylinder
  as their destination.

- [ ] **Prepare drives from the interactive mode:** set up each kind of drive pnp uses without leaving it: a
  code cylinder (a key drive, with LUKS2 encryption if wanted) and the raw pnp drives used by pairs and groups
  (courier, self drive, kill card), followed by the capacity check. Today that takes `cryptsetup` and
  `pnp-courier-setup` by hand. Erasing a drive needs root and pnp never runs as root, so the interactive mode
  would hand that one step to a small, separately readable helper (asking for the password through `sudo` or
  `pkexec`), with the same safeguards as now: external drives only, nothing mounted, the drive shown and ERASE
  typed before anything is changed.

- [ ] **Ctrl-C cancels an operation, not the session:** today Ctrl-C during an operation in the interactive mode
  stops it and ends the whole session. Going back to the file browser instead would mean every operation that can
  be interrupted leaves everything clean for the next one in the same process: no part files left under hidden
  names, locked buffers wiped, the pool reservations of group messages released, the Remote layer processes back in
  step. The risk is crash safety: pnp's promise never to leave a half-written file under a real name is tested
  operation by operation, and each operation's cancel path would need the same tests before this is done.

## Risky quality-of-life improvements

Convenient, but each works against part of the design. Only with a good answer to the risk.

- [ ] **Show a generated passphrase as a QR code** (interactive mode and `--gen-passphrase --qr`), opt-in only.
  Risks: the encoder must be hand-written (libc only: about 400-600 lines of Reed-Solomon, layout and masking to
  audit, and a wrong code still scans as something); a phone that scans it keeps the passphrase in its photos,
  clipboard or history, often backed up to the cloud, which breaks "keep it apart from the key"; and a camera
  can read it from across the room. If done: a warning beside it, and tests that decode the drawn code with an
  independent decoder.

## Other

- [ ] **Physical noise as extra random sources:** a microphone listening to background noise, or an SDR tuned to an
  empty frequency (mostly the receiver's own thermal noise). Each would be XORed in with the others, never used
  alone. Each needs its own SP 800-90B assessment, extraction that's information-theoretic rather than a hash,
  and health tests that catch someone injecting sound or a radio signal. To stay libc-only, likely as an "external
  source": a separately audited capture program feeding pnp through a FIFO.
- [ ] TPM 2.0 (`/dev/tpmrm0`) as an extra hardware source, for machines whose TPM isn't already behind
  `/dev/hwrng`.
- [ ] arm64 packages (no RDSEED there: `/dev/hwrng` only).

## Completed

### PNP Remote

- [x] **HQC-256 in the inner layer** (0.1.2-alpha.0), beside FrodoKEM and ML-KEM, so that layer no longer rests on
  lattices alone: against a quantum attacker a package now needs lattices, Goppa codes and quasi-cyclic codes all
  broken. Written to the HQC team's specification of 2026-10-12, matching their reference implementation's 100
  known-answer vectors and its Reed-Solomon vectors (beyond the code's capacity too). About 7 KB more per key and
  14 KB per package; alpha.17's v3 bundles and packages are refused with the reason.
- [x] **Remote v3, without HQC** (0.1.1-alpha.17): sntrup1277 beside Classic McEliece in the outer layer (the first
  post-quantum KEM in pnp outside Keccak; tests check the outer layer's code has no Keccak symbol and, in test
  builds, trap any Keccak call outside McEliece), ML-DSA-87 beside SLH-DSA in every signature, each part signing its
  own labelled input with the signer's fingerprint, and ECDSA and ECDH on P-384 in place of Ed25519 and X25519. Remote
  v2 retired: its files refused with the reason, its documentation in docs/old/. HQC is still to come (above).
- [x] **Known answers for the combiners** (0.1.1-alpha.15): both layers' combiners, the outer keystream and keyed
  BLAKE2b checked against hashlib working from the format's description (tests/remote_vectors.py), and a check that
  one bit of any input changes the keys. A combiner using 32 of its 128 secret bytes passed every test before.
- [x] **The threat model's "one code base" section** (0.1.1-alpha.15): what pnp's layers share in code and what
  limits each, and pnp on a LUKS drive as two independent implementations for data at rest ("CSfC-shaped, not
  CSfC-approved").
- [x] **Two layers in every package** (0.1.1-alpha.15): FrodoKEM + ML-KEM inside (SHAKE256, ChaCha20, one-time MAC),
  Classic McEliece + X25519 outside (BLAKE2b throughout), so one coding mistake in a combiner, cipher or tag exposes
  one layer.
- [x] **Each layer in its own process** (0.1.1-alpha.15): the layer keys never exist in the main process; each layer
  process can open no file and holds only its pipes (and the random source when encrypting).
- [x] **The cross-check build** (0.1.1-alpha.15): `make xcheck` builds `pnp-xcheck`, which redoes Remote's
  cryptography with liboqs and OpenSSL and stops on any difference; never packaged.
- [x] **Layer processes that hold nothing of the main process's** (0.1.1-alpha.16): in 0.1.1-alpha.15 they were
  copied from the main process after the keys were read, and held them all. Now they start before any secret exists
  (in the interactive mode too), each package runs in a fresh worker per layer, every message carries a counter, and
  the slot, a locked bundle's key and private identities are kept in memory a later copy wouldn't get. Tested by
  memory scans in each layer process and a comparison of runs with different keys (tests/remote/layers.sh).
- [x] **Wipe what Ed25519 signing leaves on the stack** (0.1.1-alpha.16): the helpers wipe their intermediate
  values, and signing ends by zeroing the stack its helpers used (register spills); tests/test_pq.c compares the
  stack after signatures with two keys and finds no key-dependent byte (1,191 before).
- [x] **Say what a bundle gives away about the packages sent with it** (0.1.1-alpha.16): docs/remote.md, "What
  'hard to trace' doesn't cover". The format change is still to do (above).
- [x] **"1 key", not "1 keys"** (0.1.1-alpha.16), in the messages of `--remote-keygen`, `--remote-drop` and
  `--retire-drop`.
