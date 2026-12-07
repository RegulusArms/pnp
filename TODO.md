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

PNP Remote, the computational suite for people who can't meet ([docs/remote.md](docs/remote.md)), is at Remote v3
(since 0.1.1-alpha.17, with HQC-256 since 0.1.2-alpha.0): six key encapsulations in two layers, each layer in its
own process, every signature made with ECDSA P-384, ML-DSA-87 and SLH-DSA, the sender sealed inside every package,
drop bundles and drop notices, fingerprints in words, and an optional cross-check build. Remote v1 and v2 are
retired (0.1.1-alpha.13 and 0.1.1-alpha.17). Still to come:

- [ ] **HQC-256 against FIPS 207** once NIST publishes it: pnp follows the HQC team's specification of 2026-10-12
  and their reference implementation (one domain byte where the two differ); if the standard differs, Remote's
  layout changes again.
- [ ] **Remote v4, a third layer from rival states (on hold):** a new outermost layer whose key encapsulations,
  ciphers, hashes and tags come from the national standards of states that don't cooperate with the US or with each
  other, such as China and Russia, with a third state still to choose. Today's outer layer becomes the inner one, and
  today's inner layer becomes the core. Every Remote layer would then also rest on a different standards body, so a
  weakness planted by one state's agency reaches only its own layer. Because the new layer sits outermost and runs in
  its own process, its code never holds the plaintext. On hold until China and Russia have each published a
  post-quantum key encapsulation with its parameters fixed: their current standards are elliptic-curve only, so a
  quantum computer would break them. China's call (NGCC) published its first-round candidates in September 2026.
  v4 is also to give signatures and fingerprints a part designed and standardised outside NSA and NIST.
- [ ] **Keep the private bundle's keys out of the main process too:** today it reads a slot (and unlocks it, for a
  locked bundle) before handing each layer its three private keys and wiping its copy (the layer processes, started
  before that, no longer get a copy: 0.1.1-alpha.16). Each layer process could read its own part of the slot, with a
  key of its own for locked bundles, so no single process ever holds all six.
- [ ] **A random tag for each key instead of the bundle ID in the clear:** every package carries its bundle's ID and
  key number, so packages from one bundle can be linked and counted, and anyone who has seen a paired bundle can tell
  who sent a package and to whom (docs/remote.md says so). A tag per key, known only to the bundle's two sides, would
  take that away; it changes the package and bundle layouts.
- [ ] **Pin the CSfC sources:** the NSA documents behind the two-layer reasoning were seen only in search excerpts
  (docs/research.md); read them in full and cite titles, versions and wording.
- [ ] **An experimental profile,** clearly labelled, for what isn't ready for the default: oversized, non-standard
  parameters (larger FrodoKEM and Classic McEliece instances) with no validated security estimate, and SDitH as a
  fourth signature part (signatures from decoding random codes, a family no other part uses; in NIST's third round
  of additional signatures), measured for size, speed and code before it could join the default.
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
  800-56A, SEC 1, RFC 6979, and the FrodoKEM, Classic McEliece, NTRU Prime and HQC specifications, line by line (today the code agrees byte for byte with OpenSSL,
  liboqs and the `cryptography` package on test vectors).
- [ ] **Constant-time checks for the new code:** the compiler check that guards the MAC (docs/constant-time.md),
  extended to FrodoKEM's sampler and rejection mask, ML-KEM's reduction and selection, Classic McEliece's
  decoder, ML-DSA's reductions and hints, sntrup1277's reductions, sort, inversions and decapsulation's choice, HQC's sampling, decoding and decapsulation's
  choice, and
  P-384's field arithmetic, table scan and RFC 6979 nonce (docs/constant-time.md says what each is written to do);
  and a measurement of what P-384 signing leaves on the stack, as was done for Ed25519.
- [ ] **The independent audit** to cover src/keccak.c, slhdsa.c, mldsa.c, frodo.c, mlkem.c, hqc.c, mceliece.c,
  sntrup.c, sha512.c, p384.c, words.c, remote.c, rlayer.c, rlayer_outer.c, rcli.c and rsign.c.

## Interactive mode

- [ ] **Colours for where Remote files are:** in the Remote screen's pickers, identities and keys on the code
  cylinder in green, those in the current folder in yellow (today they're told apart by a label).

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

### Interactive mode

- [x] **Remote identities and bundles on the code cylinder** (0.1.2-alpha.1): with a code cylinder chosen, PNP
  Remote's identities, trust, spent keys and drop list live in its `pnp-remote/` folder; the Remote screen's pickers
  list the identities and private bundles kept there (and, for whom a bundle is for, the identities trusted there),
  and new private identities and bundles go there. On the command line the same with `--cylinder PATH` or
  `PNP_CYLINDER`.
