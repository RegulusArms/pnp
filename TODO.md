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

- [ ] **Retire Remote v1:** Remote v2 replaces it. v1's formats and design stay described in the documentation
  (docs/remote-format.md, docs/remote.md), but pnp will stop making and reading v1 files, so v1 material can no
  longer be accepted on the strength of its SLH-DSA signature alone.
- [ ] **Clean every name pnp prints:** some commands (`--fingerprint`, `--bundle-info`) print a name from a file
  without replacing control characters, and `--remote-identity` accepts them in a new name.
- [ ] **Check the sealed header's integrity before reading it:** a tag of its own over a v2 package's sealed
  header, so a tampered package always gives the same error.
- [ ] **Signatures and fingerprints that survive a SHAKE256 weakness:** Ed25519 to sign a SHA-512 digest and the
  v2 fingerprint to gain a SHA-512 part, so the table in docs/remote.md ("SHAKE256 weakened") holds as written.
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
inside every package, fingerprints in words, `--expect`, upgrade statements, drop notices) since 0.1.1-alpha.11
([docs/remote.md](docs/remote.md)). Still to come:

- [ ] **An experimental profile:** oversized, non-standard parameters (larger FrodoKEM and Classic McEliece
  instances), clearly labelled as having no validated security estimate.
- [ ] **A reference decryptor and composition test vectors for Remote:** a short script, written from
  docs/remote-format.md alone with independent libraries, that checks a bundle's signature and decrypts a package
  (v1 and v2), so that anything the format document leaves out shows up; and a small fixed-randomness bundle and
  package published with their hashes.
- [ ] **One table of every magic pnp writes or reads**, across Native, shares, protected keys, pairs and groups,
  couriers, kill notices and Remote (Remote's is in docs/remote-format.md).
- [ ] **Edge-case vectors for X25519 and Ed25519** from Project Wycheproof, beside the RFC and cross-checked ones.
- [ ] **Endorsements (later):** an organisation's identity vouching for its members' identities, so that one
  widely published fingerprint (a newspaper's, printed in every issue) lets a source check its journalists. pnp
  would always say whose word it is taking.
- [ ] **Re-reading the standards against the code:** FIPS 202, 203, 205 and 180-4, RFC 7748 and 8032, and the
  FrodoKEM and Classic McEliece specifications, line by line (today the code agrees byte for byte with OpenSSL,
  liboqs and the `cryptography` package on test vectors).
- [ ] **Constant-time checks for the new code:** the compiler check that guards the MAC (docs/constant-time.md),
  extended to FrodoKEM's sampler and rejection mask, ML-KEM's reduction and selection, and Classic McEliece's
  decoder.
- [ ] **The independent audit** to cover src/keccak.c, slhdsa.c, frodo.c, mlkem.c, mceliece.c, sha512.c, c25519.c,
  words.c, remote.c, rcli.c and rsign.c.

## Interactive mode

- [ ] **Remote identities and bundles on the code cylinder:** when a code cylinder is chosen, the Remote screen
  (R) should list the identities and private bundles kept on it, not only those in the current folder, when signing,
  sharing, upgrading an identity, making bundles or drop notices, or choosing whom to send as. Identities and keys
  on the cylinder show in green, those in the current folder in yellow. New private
  identities and bundles should be offered the cylinder as their destination.

- [ ] **Prepare drives from the interactive mode:** set up each kind of drive pnp uses without leaving it: a
  code cylinder (a key drive, with LUKS2 encryption if wanted) and the raw pnp drives used by pairs and groups
  (courier, self drive, kill card), followed by the capacity check. Today that takes `cryptsetup` and
  `pnp-courier-setup` by hand. Erasing a drive needs root and pnp never runs as root, so the interactive mode
  would hand that one step to a small, separately readable helper (asking for the password through `sudo` or
  `pkexec`), with the same safeguards as now: external drives only, nothing mounted, the drive shown and ERASE
  typed before anything is changed.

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
