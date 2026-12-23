# Threat model

What pnp protects against, what it can't, and every assumption its guarantee rests on. The README's "What the
guarantee rests on" is the short version; this is the long one.

## What pnp promises

pnp holds two suites. The promises below are PNP Native's, the suite for a world where P = NP. PNP Remote, the suite
for a world where computational security is degrading over time, promises less and only computationally: see
[8. PNP Remote](#8-pnp-remote-docsremotemd-computational-only).

For a file encrypted with an honest copy of pnp (PNP Native) on a trustworthy computer:

1. **Secrecy.** Without the key, the ciphertext tells an attacker nothing about the file except its size bucket (a
   power of two, at least 1 MiB, or the `--size` chosen; with `--format 2`, its exact length), however much
   computing power they have, even if P = NP, as long as the pad is truly random, used once and kept secret.
   (One-time pad: [format.md](format.md).)
2. **Integrity.** Any change to the ciphertext or the key, even one bit, is detected when decrypting (or with
   `--verify`), and nothing is written, except with probability at most (L + 1) / (2^127 − 1) per forgery attempt
   (L: the file's length in 8-byte blocks; about 2^-90 for a 1 TiB file), whatever the forger's computing power. (Wegman-Carter one-time MAC: src/mac.c.)
3. **No lost files (a design objective).** A failure, a cancel or a crash is designed never to leave a
   half-written file under a real name, never to replace an existing file without `-f`, and never to lose the
   old key when `-f` replaces one. This is tested by killing pnp at every step of saving. A power cut is meant to
   be covered by the same design (fsyncs before each rename and of the folder after), but that remains an
   objective until real power-loss testing is done (TODO.md). ([recovery.md](recovery.md).)

Secrecy and integrity are *information-theoretic*: they don't depend on any problem being hard to compute. That's
the point of PNP Native. Everything below is about what they rest on.

## Who pnp defends against

| Attacker | What they have | Why they lose |
|---|---|---|
| Someone who gets the ciphertext | The `.pnp` file: a stolen laptop or backup, cloud storage, a network capture | The pad is random, as long as the file and used once, and the rest of the container is hardware noise: the whole container is uniformly random to them. They learn its size (the file's power-of-two bucket, or the `--size` chosen), nothing else. No computing power helps, now or after P = NP. |
| Someone who changes the ciphertext | Write access to the `.pnp` file or the key | The one-time MAC: a change passes only by luck, about 2^-90 at worst. |
| Someone with a stolen key file, under `--protect` | The key file, no passphrase | Each passphrase guess costs about 1 GiB of memory and seconds (Balloon and Argon2id). **Computationally secure only**: this slows them, it doesn't stop a state-level attacker, and it isn't part of the P = NP claim. |
| A state, with a practical P = NP algorithm, holding a stolen locked key and its ciphertext | Both files, no passphrase | **Nothing in `--protect` or LUKS stops them for long.** They search the 256-bit ChaCha20 (or AES) key directly; a guess is checked with one cipher block against known bytes of the file, with no memory-hard hashing in it. The time depends only on how good the algorithm is ([chart](https://pnp.regulusarms.com/p-np.html)). Physical custody and shares are what keep them out. |
| Someone who finds or steals your key drive, locked | The drive, encrypted with LUKS as [code-cylinder.md](code-cylinder.md) sets it up, no passphrase | They must copy the whole drive and guess the passphrase at about 1 GiB and seconds per guess (Argon2id). **Computationally secure only**, like `--protect`: it makes stolen keys expensive, not safe, and isn't part of the P = NP claim. Unlocked, it protects nothing. |
| Someone who can make you hand over "the key" | The container, and you | Hidden files and decoy keys ([hidden.md](hidden.md)): every key opens one range of the container and says nothing about the rest, and a decoy key is distributed exactly like a real one. They can't prove there's another key; they can still disbelieve you. Deniability, not immunity. Revealed keys that overlap, or a decoy kept beside the real key of its bytes, give it away. |
| Someone with some but not all shares (`--shares N`) | Up to N-1 shares | Any N-1 shares are uniformly random whatever the pad is: they reveal nothing, information-theoretically. |
| A future attacker with a P = NP algorithm | Old ciphertexts, recorded today | Same as the first row: a one-time pad isn't a computational problem to solve. |
| A bug in pnp, exploited through a crafted file | A ciphertext, key, passphrase file or file name you open | Parsers are fuzzed and statically analysed in CI; once its files are open, pnp's sandbox stops it from reaching the network, running programs or touching other files (src/sandbox.c). Defence in depth, not a promise. |
| Someone who swaps your key drive for one with the same name | A USB stick labelled KEYS | The interactive mode remembers the drives it wrote keys to by filesystem UUID and warns about a stranger with a known name. A warning only: a careful attacker can copy a UUID too. |

## Who pnp can't defend against

These aren't bugs: no file encryption program can stop them, and pnp doesn't pretend to.

- **Anyone who controls the computer that encrypts or decrypts.** Malware, a keylogger, another user with root, a
  compromised kernel, or physical access while it runs: they can read the file and the pad from memory, change
  pnp, or replace the random sources. pnp locks its buffers in memory and keeps them out of core dumps and swap,
  but that only stops accidents, not an attacker who owns the machine.
- **The host of a virtual machine.** It sees all of the guest's memory and decides what RDSEED and `/dev/hwrng`
  return. pnp says so when it detects a hypervisor (`note: this is a virtual machine`). Encrypt on a physical
  machine.
- **Anyone who holds the key** (and the passphrase, with `--protect`). The key *is* the secret. Keeping it apart
  from the ciphertext and in your physical custody is your part ([code-cylinder.md](code-cylinder.md)).
- **Side channels on the same machine at the hardware level** beyond what pnp's constant-time code covers:
  power analysis, electromagnetic emanations, cold-boot attacks on RAM. See [constant-time.md](constant-time.md)
  for what is covered.
- **Traffic analysis, beyond the size bucket.** A container's size tells which power-of-two bucket the file falls
  in (at least 1 MiB); `--size` with the same size for every file hides even that. Hidden files don't change it.
  When, how often and to whom containers are sent isn't hidden. With `--format 2`, the ciphertext is exactly as
  long as the file (plus 40 bytes). A group message is as long as its content plus its frame, unless it's sent with
  `--pad` (a size bucket, or a fixed size, at the cost of pool pad).
- **A forged pnp package, if P = NP.** The apt repository's RSA signature, HTTPS and git's hashes are only
  computationally secure. The README's "Disclaimer: if P = NP, build from source" says how to avoid trusting
  them. [reproducible.md](reproducible.md) says how to check a published package against your own build.

## The assumptions, one by one

Each is something pnp relies on and can't prove by itself.

### 1. At least one hardware random source is truly random

The pad is the XOR of every healthy hardware source (`/dev/hwrng`, RDSEED) and `getrandom()`. If the sources are
independent, the XOR is at least as unpredictable as the best of them, so one weak or backdoored source can't
make the pad worse. But if *every* hardware source is predictable to the attacker (a backdoored CPU and a
backdoored RNG chip working together, say), the pad is only as strong as `getrandom()`'s ChaCha20: still
excellent, but computationally secure only.

- What pnp does: SP 800-90B health tests on each source's raw bytes (start-up and continuous; src/rng.h has the
  numbers), and refuses to encrypt without at least one healthy hardware source. It never falls back to
  `getrandom()` alone.
- What it can't do: no test can prove a source unpredictable. The health tests catch failures (stuck, repeating,
  badly biased output), not a clever backdoor. [entropy.md](entropy.md) has measurements of real sources.
- What you can do: use more than one kind of source (a CPU with RDSEED *and* a separate hardware RNG, such as a
  USB TRNG behind `/dev/hwrng`); check `pnp --sources`.

### 2. The pad is never reused

pnp makes a fresh pad for every file and never writes it anywhere but the key file. Reuse could only come from
outside: copying a key file and using it for another file by hand, or two machines with identical, broken
sources (assumption 1 again). pnp has no option to encrypt with an existing key.

### 3. The key stays secret and apart from the ciphertext

pnp can help (`--key-out` writes the key straight to another drive, so it never touches the ciphertext's disk;
`--shares` splits it; `--protect` locks it), but where you keep the key is up to you.

Note what pnp can't control on the disk itself: a key once written to a disk may survive deletion (SSD wear
levelling, copy-on-write filesystems, backups, snapshots). Write keys to a drive you control from the start.

### 4. The computer is trustworthy while pnp runs

See "Who pnp can't defend against". Defence in depth only: no swap or core dumps for secrets (locked memory,
`--strict` to insist on it), wiped buffers, a sandbox once files are open, a warning in virtual machines.

### 5. The pnp you run is honest

Build from reviewed source if P = NP worries you, or check the published package against your own build
([reproducible.md](reproducible.md)). The code is kept small and libc-only so it can be read by hand.

### 6. The MAC's arithmetic and the format are implemented correctly

The integrity bound is a theorem about the Wegman-Carter construction; it holds only if mac.c computes it right.
tests/test_mac.c and tests/xorcheck.c recompute every tag independently (a different multiplication method), and
the format parser is fuzzed. An independent audit is still planned (TODO.md).

### 7. Pairs and groups (docs/group.md)

Seals and messages rest on the same one-time MAC and pad as everything else, with keys swapped at a meeting. Group
signatures add three assumptions of their own:

- **An honest majority:** at most ω members cheat (set at the meeting, shown by `pnp --info`). Members who leave
  or are removed count against ω.
- **Custody of the splits:** no signer ever reads how the recipients split its functions. A courier only passes
  between its owner and one member. With one courier per person, reused between members, pnp overwrites and reads
  back every courier between visits, and this also assumes nobody recovers what the overwrite didn't reach while
  holding it: remapped sectors on a spinning disk (preferred), or wear-levelled copies inside a flash chip.
- **No restored key files:** a signing slot or pad range used twice breaks everything. pnp burns each one before
  using it (and two pnp processes on one group folder take turns, through a lock on the pool or signing file), but
  a group folder restored from a backup, or a copy of one, would bring used ones back.
- **The kill threshold counts signatures over one notice:** a member's signature counts only for the exact notice
  it was checked over, so no member can put a notice of their own under another member's notice ID to borrow that
  member's signature. A killed set's signatures are refused from then on.

Validity windows rely on honest members' clocks (each checks messages against its own clock), not on cryptography.
Who talks to whom is hidden from outsiders, but timing isn't, and neither are file sizes unless messages are sent
with `--pad`.

### 8. PNP Remote (docs/remote.md): computational only

PNP Remote is outside the information-theoretic promise altogether. Its packages can be kept by anyone who sees
them and decrypted whenever all their key encapsulations (Classic McEliece, FrodoKEM, ML-KEM, HQC-256, sntrup1277
and ECDH P-384) or both layers' combiners fall: harvest now, decrypt later. A quantum computer removes ECDH and ECDSA P-384,
leaving the five post-quantum KEMs and, for signatures, ML-DSA and SLH-DSA. On top of that it assumes:

- **Fingerprints compared out of band:** trusting a `.pub` file without comparing its fingerprint lets whoever
  swapped it read and forge everything. pnp never trusts on its own.
- **Each layer's combiner behaves like a good hash:** SHAKE256 for the inner layer, keyed BLAKE2b for the outer
  (since 0.1.1-alpha.15; before, SHAKE256 alone made the one package key). A package falls if both layers' keys
  fall, each through its KEMs or its combiner. Every
  signature has three parts, all of which must verify: ECDSA P-384 and ML-DSA-87 sign a SHA3-512 and a SHA-512
  digest side by side, SLH-DSA the SHA3-512 one; every fingerprint is a SHAKE256 half and a SHA-512 half. A forged
  signature needs all three parts forged, so a weakness in SHAKE256 alone isn't enough while ECDSA (and SHA-512) holds
  against a classical attacker; against a quantum attacker it needs SLH-DSA and ML-DSA both broken (both use
  SHAKE inside). Matching a fingerprint needs both hash families broken.
- **Fingerprints checked against a source the attacker doesn't control:** for a drop bundle, the page a source
  downloads from can replace the identity and the bundle together. `--expect` makes the comparison exact and the
  same-name warning catches the obvious impersonation, but neither helps if every place the fingerprint appears is
  the attacker's. A drop notice shows which bundle the owner calls current as of its date; it can't prove it is the
  latest notice.
- **Trust kept on a code cylinder is as safe as the cylinder:** with `--cylinder` (or the interactive mode's
  cylinder), the trusted identities are files in its `pnp-remote/trusted/`, and anyone holding the unlocked drive
  can add one, which then counts as trusted. Kept on the computer, that took the user's account. Nothing signs the
  list: what protects it is custody of the drive and its encryption (LUKS2), as for the keys on it. A swapped drive
  under a known name is warned about (filesystem UUID), not refused.
- **No v1 or v2 signature is accepted:** Remote v1 (SLH-DSA alone) was retired in 0.1.1-alpha.13 and v2 (Ed25519 +
  SLH-DSA) in 0.1.1-alpha.17; pnp refuses their files, so every signature it accepts has all three of v3's parts.
- **Single use is kept:** the sender's record (`~/.local/state/pnp/remote/`, or the code cylinder's
  `pnp-remote/spent/`) and the recipient's slot destruction. A cylinder copied back from an old backup un-spends keys.
  A private bundle copied (or backed up) before a slot is destroyed keeps that key alive in the copy, and overwriting
  in place isn't guaranteed on flash or copy-on-write filesystems. Two pnp runs decrypting with the same private
  bundle at once take turns: each holds the bundle's lock (flock) from reading a key's state until it has destroyed
  the key, so the second finds it destroyed. The lock binds pnp processes using that file, not a copy of it.
  A key that can't be destroyed after decrypting (the drive failing, say) leaves the plaintext in place with a
  SECURITY WARNING that the key is still there; a private bundle pnp can't write to is refused before decrypting.
- **One bundle per correspondent:** pnp refuses a bundle made for someone else, since two senders sharing one would
  collide on keys (the second package couldn't be decrypted).
- **Drop bundles give up single use within a period:** everyone sending in a period uses that period's key, so
  whoever takes the private drop bundle before a key is destroyed reads everything sent with it (no forward
  secrecy within a key's lifetime). Destruction happens at a pnp run on the computer that made the drop bundle
  (it keeps a list), or, for one made with a code cylinder, at a run that names the cylinder; a copy elsewhere keeps
  its keys, and so does the cylinder while it isn't plugged in. The sender's anonymity covers the package: no name or key
  in the clear, the signature encrypted (in v3 every package, paired ones too, seals its sender, and paired and drop
  packages look alike). How the package travels, and what the files themselves give away, are
  outside pnp. A retired drop bundle stays validly signed: senders learn of the retirement only from the owner.

### 9. One code base: layers independent in mathematics, and how far in code

pnp's layers of protection are independent **mathematically**: Remote's six KEMs rest on unrelated problems, and
the one-time pad rests on no problem at all. In **code** they are much less independent, because one author wrote it
all and much of it is shared. A programming mistake doesn't respect mathematical boundaries: one wrong length in
shared code can defeat every layer that runs through it, and still decrypt correctly, so nothing shows it.

What is shared, and what has been done about each:

| Shared code | What a mistake there could do | What limits it |
| --- | --- | --- |
| Keccak (src/keccak.c): SHA-3/SHAKE inside FrodoKEM, ML-KEM, HQC-256, Classic McEliece, SLH-DSA and ML-DSA, and the inner combiner | Weaken four KEMs, the inner layer and both post-quantum signature parts at once | FIPS 202 vectors and byte-for-byte agreement with OpenSSL and liboqs (tests/test_pq.c); the outer layer's own steps avoid SHA-3 (BLAKE2b, checked with nm, and a trap in test builds), so sntrup1277's secret (SHA-512 inside) and ECDH's still reach its key; ECDSA P-384 signs a SHA-512 digest beside it |
| The combiners | Drop or mis-size an input, quietly turning "all five must break" into "one must" | Since 0.1.1-alpha.15: two combiners in two layers on different hashes; known answers from hashlib (tests/remote_vectors.py) and a check that one bit of any input changes the keys. Before, a combiner taking 32 of its 128 secret bytes passed every Remote test |
| The ciphers and tags | A key, nonce or offset mistake exposes the file whatever the KEMs do | Two layers: ChaCha20 + one-time MAC inside, BLAKE2b keystream + keyed BLAKE2b outside, so one mistake exposes one layer |
| Process memory | A memory bug (the 0.1.1-alpha.12 base64 overflow is the kind) reads any key in the process | Each layer's keys live only in its own worker process, started for one package from a layer process that was itself started before anything secret existed (in the interactive mode too), so no layer process holds a copy of the main process's secrets or the other layer's keys, and the next package doesn't find the last one's leftovers; each can open no file and holds only its pipes (src/rlayer.c, seccomp). In 0.1.1-alpha.15 the layer processes were copied from the main process after the keys were read, and held them all: fixed in 0.1.1-alpha.16. The main process still holds the slot's private keys briefly, and the identity key when signing |
| The random sources (src/rng.c) | Predictable output makes every encapsulation predictable at once | Hardware sources health-tested and XORed with `getrandom()`: a mistake in the hardware mixing leaves the kernel's CSPRNG, enough for Remote's computational claim; a mistake in the whole path defeats everything |
| Timing, the compiler, build flags | Leaks or miscompilation across every layer | Constant-time checks on the MAC code (run.sh; the curve code written for it, not yet checked: docs/constant-time.md), hardening flags, reproducible builds; not covered by tests in general |
| The author | The same misunderstanding of a standard in two places | Test vectors from independent implementations; the cross-check build (`make xcheck`: liboqs and OpenSSL redo every Remote computation at run time and pnp-xcheck stops on any difference); an independent audit (TODO.md) |

Test vectors only test the inputs they contain. The cross-check build tests the inputs actually used, but catches
wrong answers, not timing leaks or a missing check on malformed input.

**Two independent implementations for data at rest.** A pnp file (a one-time-pad ciphertext, a key, or a Remote
package) kept on a LUKS-encrypted drive ([code-cylinder.md](code-cylinder.md)) sits under two encryptions written by
different people: pnp's own code, and the Linux kernel's dm-crypt. That is the shape of the NSA's Commercial
Solutions for Classified data-at-rest designs (an inner file-encryption layer under an outer full-disk-encryption
layer from independent implementations), and the reason is the same: a flaw in one implementation shouldn't expose
both. It is **CSfC-shaped, not CSfC-approved**: neither layer is evaluated or listed for CSfC, LUKS is
computational only, and for a one-time pad the inner layer is the one that needs no assumption at all.

## Where each defence lives

| Defence | Code | Checked by |
|---|---|---|
| Hardware sources, health tests, fail closed | src/rng.c | tests/test_health.c, tests/core.sh |
| One-time pad, key and share files | src/main.c | tests/xorcheck.c (independent) |
| Hidden files, placement, decoy keys | src/main.c | tests/hidden.sh (xorcheck on every key, placement statistics) |
| One-time MAC | src/mac.c | tests/test_mac.c, xorcheck.c, constant-time check in run.sh |
| Header parsing (CLI and interactive mode) | src/format.c | tests/fuzz/fuzz_header.c, fuzz_verify.c |
| Atomic writes, crash safety | src/fileio.c | crash tests in tests/core.sh (PNP_TEST_CRASH_AT) |
| Locked, wiped memory; `--strict` | src/main.c, kdf.c | tests/core.sh |
| Sandbox (seccomp, Landlock, no_new_privs) | src/sandbox.c | tests/core.sh (PNP_TEST_PROBE) |
| `--protect` (computational only) | src/protect.c, kdf.c, blake2b.c, chacha20.c | tests/test_kdf.c (RFC vectors) |
| Terminal safety (file names, key input) | src/main.c pnp_clean, src/tui.c, src/keys.c | tests/core.sh, tests/fuzz/fuzz_keys.c |
| Key drive identity | src/tui.c | tests/core.sh |
| Seals and messages (pairs, groups) | src/gmsg.c, group.c | tests/group.sh |
| Group signatures, parameters | src/uss.c, meeting.c | tests/test_uss.c (independent vectors, exhaustive check), group.sh |
| Meetings, courier drives | src/meeting.c, courier.c, gmeet.c | tests/group.sh, tests/fuzz/fuzz_courier.c |
| Kill notices, leaving | src/kill.c | tests/group.sh, tests/fuzz/fuzz_kill.c |
| Group file parsing | src/group.c | tests/fuzz/fuzz_group.c |
| PNP Remote primitives (computational) | src/keccak.c, sha512.c, p384.c, mldsa.c, slhdsa.c, frodo.c, mlkem.c, mceliece.c, sntrup.c | tests/test_pq.c (OpenSSL, liboqs, hashlib, `cryptography` and RFC vectors), tests/run.sh (no Keccak symbol in the outer layer's object files) |
| PNP Remote's two layers and their processes | src/rlayer.c, rlayer_outer.c, sandbox.c (PNP_SB_LAYER, PNP_SB_WORKER), blake2b.c (keyed), fileio.c (pnp_secret_alloc) | tests/test_pq.c (hashlib vectors: both combiners, outer keystream, keyed BLAKE2b), tests/remote/pkg.sh (PNP_TEST_LAYER_PROBE, PNP_TEST_LAYER_CRASH, PNP_TEST_KECCAK_MUTATE, both layers' tags), tests/remote/layers.sh (each layer process's memory scanned for markers beside the main process's secrets, failing with 0.1.1-alpha.15's order; runs with different keys compared byte by byte; the pipes kept in step) |
| The cross-check build (optional, never packaged) | src/xcheck.c | tests/xcheck/run.sh (PNP_TEST_XCHECK_BREAK: each comparison made to fail) |
| PNP Remote files, trust, single use | src/remote.c, rcli.c, rsign.c, words.c | tests/remote/ids.sh, pkg.sh, tests/fuzz/fuzz_remote.c |
| The sealed sender, composite signatures, `--expect`, drop notices; v1 and v2 files refused | src/remote.c (rm_env_*, rm_csign, rm_retired), rcli.c | tests/remote/pkg.sh, ids.sh, sign.sh, drop.sh (PNP_TEST_WRONG_SIGNER), tests/fuzz/fuzz_remote.c |
| Drop bundles: key windows, expiry, retirement, the sender inside | src/remote.c, rcli.c (pnp_remote_sweep) | tests/remote/drop.sh (PNP_TEST_NOW, PNP_TEST_WRONG_SIGNER), tests/fuzz/fuzz_remote.c |
