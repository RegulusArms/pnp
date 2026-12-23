# PNP Remote: for people who can't meet

> When you can meet, eliminate the mathematical problem. When you cannot meet, make the mathematical problem as
> expensive as possible.

pnp's core needs a meeting: a one-time pad has to reach the other person by hand, and nothing about the ciphertext
then depends on any hard problem. PNP Remote is for people who can't meet. It is a **separate, explicitly weaker
security model** inside pnp: **COMPUTATIONAL SECURITY** only, never part of the P = NP claim. Its aim is to make
each file expensive to recover, not to make recovery impossible.

If you can't deny the adversary the answer, deny them an affordable answer.

## Profiles

pnp names each way of protecting a file by the kind of security it gives, not by a promised level:

| Profile | What it is | Label |
| --- | --- | --- |
| PNP Native | Pads exchanged in person: one-time pad + one-time MAC. The reason pnp exists. | INFORMATION-THEORETIC CONFIDENTIALITY |
| PNP Protected | `--protect`: a memory-hard KDF over a passphrase, an extra lock on a Native key. | COMPUTATIONAL SECURITY |
| PNP Remote | v3: six key encapsulations in two layers (five post-quantum, plus ECDH P-384), single-use keys, every signature made with ECDSA P-384, ML-DSA-87 and SLH-DSA, the sender sealed inside every package. Drop bundles: keys anyone may send with, one per period. (v1 was retired in 0.1.1-alpha.13, v2 in 0.1.1-alpha.17.) | COMPUTATIONAL SECURITY |

Native's guarantee holds when the pad is uniformly random, at least as long as the file, never reused, kept secret
in transit and in storage, and the computers at both ends aren't compromised.

Every remote file has its own magic ([remote-format.md](remote-format.md)), so no remote package can be mistaken for a Native ciphertext,
and every remote encrypt and decrypt says which profile it is.

## Three worlds

pnp doesn't have to predict which mathematical future arrives:

| World | PNP Remote | PNP Native |
| --- | --- | --- |
| P ≠ NP, and today's hardness assumptions hold | Potentially very effective | Secure* |
| P ≠ NP, but the assumptions deteriorate (better attacks, quantum computers) | Potentially buys time | Secure* |
| P = NP with practical general-purpose algorithms | No dependable computational guarantee | Secure* |

\* Under the conditions above.

Why the last row offers no dependable guarantee for any public-key scheme, lattice- and code-based ones included: a scheme's private
key is a witness for its public key that can be checked quickly, which puts finding it in NP. A practical P = NP
algorithm finds it. The worst-case reductions behind lattice cryptography don't help, because the worst-case
problems they reduce to are themselves in NP. If solving costs about c·n^k, the only thing left that pushes back is
the size of the instance n ([the P = NP page](https://pnp.regulusarms.com/p-np.html) shows the same argument for
passphrases).

## The warning

Every remote encrypt and decrypt prints this, whatever `-q` says:

```
WARNING: COMPUTATIONAL SECURITY MODE

You are establishing confidentiality without a
previously shared one-time pad.

This mode relies on computational hardness
assumptions that may weaken or fail as mathematics
and computing capabilities advance.

Its objective is to maximize the economic cost
of unauthorized decryption, not to guarantee
that decryption is impossible.

An adversary may retain this package indefinitely
and decrypt it in the future.

For information-theoretic confidentiality,
exchange a one-time pad securely in advance.

PNP's preferred answer remains: meet first.
```

The interactive mode shows it as a full, flashing screen. Its first choice, the one Enter takes, is **No, go back**.

## Every cost must buy attacker cost

Making something slow for the person using it doesn't make it expensive for an attacker (slow key generation costs
an attacker nothing). So each sacrifice PNP Remote makes names the attack it makes dearer:

| Choice | The attacker cost it buys |
| --- | --- |
| Large instances: Classic McEliece's public key is 1.36 MB, FrodoKEM's 21 KB | Every known attack's cost grows with the instance; in a P = NP world, size is the only lever left |
| Five post-quantum key encapsulations from three unrelated kinds of hard problem (decoding Goppa codes; decoding random quasi-cyclic codes; lattices: plain, module and NTRU Prime's) | One mathematical breakthrough isn't enough: recovering a key needs all of them broken |
| Single-use keys: each key opens one package and is then destroyed | No amortisation: each package is its own independent problem; breaking one key opens one file |
| Each key generated from its own randomness (its own code, its own lattice) | No precomputation shared across keys |
| An unstructured lattice (FrodoKEM) beside structured ones (ML-KEM's cyclotomic module, sntrup1277's non-cyclotomic field) | A hedge against attacks that use ring or module structure |
| Hash-based signatures (SLH-DSA) beside lattice-based ones (ML-DSA-87: +4.6 KB per signature, +2.6 KB per identity) | Forging needs a hash-function break **and** a lattice break, against a quantum attacker; a bug in one of pnp's two post-quantum signature implementations isn't enough |
| ECDH P-384 as a fifth key encapsulation, ECDSA P-384 as a third signature part (+49 bytes per key set and per package, +96 per signature) | A classical attacker must break curves too; and an implementation separate from every post-quantum one, so a flaw shared by them isn't enough while the classical attacker is all there is |
| sntrup1277 in the outer layer (+2 KB per key set, +3 KB per slot, +1.8 KB per package) | Against a quantum attacker the outer layer needs Goppa codes **and** NTRU Prime broken; a flaw in pnp's Keccak no longer removes every post-quantum KEM |
| HQC-256 in the inner layer (+7 KB per key set, +14 KB per package, about 0.1 s per package) | A collapse of lattices as a family no longer removes a whole layer: against a quantum attacker the inner layer needs lattices **and** quasi-cyclic codes broken, and the package lattices, Goppa codes and quasi-cyclic codes |
| The sender's identity and signature sealed inside every package | Telling who sent a package, or testing a suspect's public key against it, needs the package's key: the same six KEMs |
| Two layers, each with its own combiner, cipher and tags, each in its own process (+16 bytes per package; the outer BLAKE2b keystream is slower than ChaCha20, and decrypting passes the container through the outer layer twice) | One programming mistake in a combiner, cipher or tag isn't enough, and neither is reading one layer's memory: an attacker needs a flaw in each layer's code, or all six KEMs broken |
| Drop keys rotated every period (a week by default), private halves destroyed after it | Limits what one stolen or broken drop key opens to one period's packages (a drop key gives up single use, see below) |

Costs that would fall only on the user (slow key generation for its own sake, cipher cascades on the file itself)
are left out.

## Remote v3: hard to trace, hard to fake, hard to break

Remote v3 (since 0.1.1-alpha.17, with HQC-256 since 0.1.2-alpha.0; the only version pnp reads) keeps the model of v1
and v2 and changes their parts
([remote-format.md](remote-format.md); v2 as it was: [old/remote-v2.md](old/remote-v2.md)). "Hard", never
"impossible": every line is computational and rests on something named.

| | Means | Carried by | Rests on |
| --- | --- | --- | --- |
| Hard to trace | an observer can't read who sent a package from it, or whether it was sent with a paired bundle or a drop bundle | the sealed signature header, one package magic, the same size for paired and drop packages, size buckets, random bundle IDs | the package key staying secret (the six KEMs) |
| Hard to fake | nobody passes as someone else, sends a package the recipient accepts without being its intended sender, or passes one package off as another | fingerprints checked out of band, composite ECDSA P-384 + ML-DSA-87 + SLH-DSA signatures (all three must verify) over the encrypted container and the header (recipient's bundle, key, every ciphertext), bundles made for one identity, the tags | SLH-DSA (SHAKE256) **or** ML-DSA (module lattices) **or**, against a classical attacker, ECDSA P-384 holding; SHAKE256 **or** SHA-512 for the fingerprints; the sender's private identity staying private |
| Hard to break | the contents stay secret | six KEMs (Goppa codes, quasi-cyclic codes, plain and module lattices, an NTRU Prime lattice, curves) in two layers, each with its own combiner, cipher and tags, each in its own processes; single-use paired keys, slots destroyed after use | one of the six KEMs holding, with its layer's combiner (SHAKE256 inside, BLAKE2b outside) and cipher (ChaCha20 inside, BLAKE2b outside) |

**What "hard to trace" doesn't cover.** Every package carries its bundle's ID and its key's number in the clear (the
recipient needs them to find the private key). So packages sent with one bundle can be linked to each other and
counted, and anyone who has seen a paired bundle (it names its owner, and the identity it was made for) can tell from
a package who sent it and to whom. A drop package names only the drop bundle, so its sender stays hidden either way.
Replacing the clear ID and number with a random tag per key is on the list (TODO.md).

None of the three survives a practical P = NP algorithm: nothing public-key does.

**What v3 changes from v2, and why.** Four gaps v2 left, and one move:

- **HQC-256 in the inner layer** (Hamming Quasi-Cyclic, NIST's fifth post-quantum KEM, from 0.1.2-alpha.0). v2's
  inner layer was FrodoKEM and ML-KEM, lattices both: an advance against lattices as a family (one covering plain and
  module LWE) would have removed the whole layer. HQC rests on decoding random quasi-cyclic codes, which share no
  structure with lattices, and none with McEliece's hidden Goppa code either. pnp follows the HQC team's specification
  of 2026-10-12 and matches their reference implementation's known-answer vectors; NIST's standard (FIPS 207) isn't
  published yet, and if it differs, pnp's layout changes with it. Its private key is the specification's 32-byte
  seed, from which every decapsulation rebuilds the key pair. The specification defines no check of a public key;
  pnp checks that its 3 unused padding bits are zero, as every honest key leaves them.
- **sntrup1277 in the outer layer** (Streamlined NTRU Prime, a lattice over a field with no cyclotomic structure,
  hashing with SHA-512 only). Against a quantum attacker v2's outer layer rested on Classic McEliece alone, and every
  post-quantum KEM pnp had ran on its one Keccak implementation (src/keccak.c). In v3 the outer layer needs Goppa codes
  **and** NTRU Prime broken, and one post-quantum KEM is outside Keccak: if src/keccak.c were wrong, the package would
  still rest on sntrup1277 (and SHA-512), reached through the outer layer's BLAKE2b combiner, keystream and tags.
- **ML-DSA-87 in every signature.** Against a quantum attacker a v2 signature rested on SLH-DSA alone; a v3 one needs
  a hash-function break **and** a lattice break, and a bug in pnp's SLH-DSA is no longer enough.
- **Each part of a signature signs its own labelled input, with the signer's fingerprint in it,** so no part can be
  read as another's, and the signature itself binds all three keys. All three must verify; there is no partial
  acceptance.
- **The classical leg moves from Curve25519 to P-384:** ECDSA P-384 replaces Ed25519, ECDH P-384 replaces X25519.
  The classical leg exists only to hold if a post-quantum part fails early, so it shouldn't be one the field is moving
  away from: the NSA's advisory PP-26-4956 (December 2026) lists EdDSA and curves other than P-384 and P-521 among
  what to flag, and OpenSSH moved `ssh-keygen`'s default from Ed25519 to ECDSA P-384 (2026-12-03). Neither gives a
  reason, and no attack on Curve25519 is known to pnp; pnp hedges against failures it can't see. The cost: RFC 6979
  nonces (hedged with fresh bytes) in place of Ed25519's built-in ones, and full point checks on every key read.

| If... | Remote v2 (retired) | Remote v3 |
| --- | --- | --- |
| better attacks arrive | holds while one of four KEMs holds | holds while one of six holds |
| a quantum computer arrives | about 128-bit security, on three post-quantum KEMs; signatures on SLH-DSA | the same level, on five post-quantum KEMs; signatures on SLH-DSA **and** ML-DSA |
| lattices collapse as a family, quantum attacker | the inner layer falls whole; the package rests on McEliece | the inner layer holds on HQC; the package rests on McEliece **and** HQC (sntrup1277 too, if the advance needs cyclotomic structure) |
| Goppa codes fall (McEliece), quantum attacker | the outer layer falls | the outer layer holds on sntrup1277; the package rests on the lattices **and** HQC |
| a coding mistake in the inner layer, quantum attacker | the package rests on McEliece | on McEliece **and** sntrup1277 |
| a flaw in src/keccak.c | every post-quantum part falls; against a quantum attacker nothing is left | the package rests on sntrup1277 against a quantum attacker (with ECDH P-384 against a classical one); signatures on ECDSA P-384 against a classical attacker, on nothing against a quantum one |
| a flaw in pnp's SLH-DSA | signatures rest on Ed25519 (classical attacker only) | hold while ML-DSA holds |
| a flaw in the classical curve, before quantum computers | Ed25519 and X25519 fall together | ECDSA and ECDH P-384 fall together; everything rests on the post-quantum parts, as it does against a quantum attacker |
| SHA-2 weakened | the SHA-512 halves; Ed25519 | the SHA-512 halves, ECDSA P-384 (SHA-384) and sntrup1277: adding sntrup1277 puts the outer layer's Keccak-free part on SHA-2 |
| practical P = NP | falls | falls |

Read "rests on" as a design goal, not a proof: the two layers together, and the composite signature, have no written
security argument yet (the combiners are of a kind with one: docs/research.md, Giacon-Heuer-Poettering).

**Packages.** Paired and drop packages share one layout and one magic (`PNPRE003`). After the clear header (bundle
ID, key number, the six ciphertexts, the ephemeral P-384 key among them, the container size) comes the **sealed
signature header**: the kind of contents (one file or several), the sender's public keys and name, and the sender's
composite signature, all encrypted with the package key, and followed by **tags of its own**, which the recipient
checks before reading a byte of it. The signature covers the clear header, the sender's keys and name, and the
**encrypted** container, so the recipient checks it before decrypting anything. Signing the header ties the
signature to this bundle, this key and these ciphertexts: the recipient can't re-encrypt a signed package to someone
else as if it had been sent to them, and an outsider can't swap the signature, which is sealed and under the tags
(docs/research.md, Davis 2001).

Receiving goes in this order: the private bundle; each layer's decapsulations; the sealed header's tags (any change
to the sealed header gives this one error, so the errors can't be used to read it byte by byte); the sealed header
(for a paired bundle, the sender must be the identity the bundle was made for, or the package is refused before its
container is read; no error repeats a name from the sealed header before the signature checks out); **pass 1**, one
read of the encrypted container to check the tags and then the signature, decrypting nothing; **pass 2**, decrypting
into hidden part files, which are put in place only if pass 2 read exactly the bytes pass 1 checked. No plaintext
from an unauthenticated package is written anywhere, at the price of reading the package twice. Replies work on
paired packages too (`--reply N`).

## Two layers: different code, not only different mathematics

The KEMs are independent **mathematically**: a breakthrough against lattices says nothing about codes or curves.
Until 0.1.1-alpha.14 they were not independent **in code**: all four secrets met in one SHAKE256 combiner, which keyed
one ChaCha20 stream and one MAC. One programming mistake there (an input dropped or cut short, a key passed twice, a
wrong offset) would have exposed every package however strong the KEMs, and every package would still have
decrypted fine, so nothing would have shown it. This was tried: a combiner that took 32 of its 128 secret bytes (so
McEliece's secret only) passed all of pnp's 247 Remote checks.

Since 0.1.1-alpha.15 the KEMs are split between **two layers**, one encrypting inside the other
([remote-format.md](remote-format.md) gives the bytes):

| Layer | KEMs | Combiner | Cipher | Tags |
| --- | --- | --- | --- | --- |
| Inner | FrodoKEM, ML-KEM, HQC | SHAKE256 | ChaCha20 | pnp's one-time MAC |
| Outer | Classic McEliece, sntrup1277, ECDH P-384 | keyed BLAKE2b (no SHA-3) | BLAKE2b keystream | keyed BLAKE2b |

Reading a package needs both layers' keys, and each layer's key needs all of its KEMs broken, so the mathematics is
unchanged: all six must fall. What changes is that a mistake in one layer's combiner, cipher or tag code now
exposes that layer only; the other still stands on its own KEMs and its own code. The outer layer avoids SHA-3
on purpose: FrodoKEM, ML-KEM, HQC and Classic McEliece all use pnp's Keccak inside, so if that one file were wrong,
sntrup1277's secret (SHA-512 inside) and ECDH's still reach the outer key through BLAKE2b. The outer steps live in
their own file (src/rlayer_outer.c), which the tests check with `nm` for any Keccak symbol; test builds also stop the
outer worker if it calls Keccak anywhere but inside McEliece. (BLAKE2b's round comes from ChaCha's, so the two ciphers are
related designs in different code; what is diversified here is the code, not the mathematics.)

**Each layer in processes of its own.** At the very start of a run that reads or makes a package (and of every
interactive session), before a passphrase is typed, a key file read or an identity unlocked, pnp starts one process
per layer. Each of these **layer parents** never touches package data: for every package it starts a **worker**, a
fresh copy of itself, which gets that layer's private keys (or public keys, when encrypting), decapsulates, makes its
keys, encrypts or decrypts the chunks the main process passes it, then wipes everything and exits. **The layer keys
never exist in the main process**, which reads and writes the files, signs and checks signatures, and parses what
comes out, and **a worker never holds anything of the main process's secrets**: it was copied from a parent that was
started before they existed. Whatever the KEMs' code leaves behind on a worker's stack goes when the worker exits, so
the next package (hours later, in an interactive session) is decoded in a clean process. Each layer process closes
every file but its two pipes (and, for encrypting, the hardware random sources, which are opened and start-up
tested before the layers are started), and runs under its own seccomp filter: reading and writing those, memory and
`getrandom`, nothing else, not even opening a file; a parent may also start and wait for its workers, a worker can't.
A memory bug in one layer's code, or in the main process's parsing of a package's contents, can then not read the
other layer's key. If a layer process stops, or a random source fails its health test in one, that package fails,
nothing is written, and the layer processes aren't used again in that run ("restart pnp"). Every message between the
processes carries a counter, so a message read out of order stops the run rather than being taken for another.

0.1.1-alpha.15 started the layer processes for each package by copying the main process after the private bundle's
slot was read and decrypted (and, when sending, after the identity was unlocked): each layer process then held a
copy of the other layer's private keys too, and the separation didn't hold. Since 0.1.1-alpha.16 the order is the
fix: the layer processes are copied from the main process before any of that exists. As a second line, the slot, a
locked bundle's key and every private identity are kept in memory that is wiped in any process copied after it was
filled.

What is still shared: the main process holds the slot's private keys briefly when reading a private bundle (until it
hands each layer its own and wipes them), and your identity's private key when signing; the random sources (rng.c);
and one author wrote both layers.

**The cross-check build.** `make xcheck` builds `build/pnp-xcheck`, which does all of PNP Remote's cryptography a
second time with liboqs (Classic McEliece, FrodoKEM, ML-KEM) and OpenSSL 3.5 (SHA-3, SHA-512, BLAKE2b, ChaCha20,
ECDH and ECDSA P-384, ML-DSA-87, SLH-DSA), from their own results where it can (a layer's keys are recomputed from liboqs's shared
secrets, not pnp's), and stops as soon as the two disagree: key generation, encapsulation and decapsulation, both
combiners, every chunk of both keystreams, every tag, the digests and all three parts of every signature. pnp's
one-time MAC has no library version; it is recomputed by plain double-and-add. sntrup1277 and HQC-256 have no
second implementation there (liboqs has only sntrup761, and HQC only in its specification's older 2025-08-22 version,
whose keys and ciphertexts differ; OpenSSL has neither): their secrets are taken from pnp's own code, and what the
cross-check then compares is everything built on them. This catches a wrong answer anywhere on the
path, not a timing leak. It is never part of pnp or its package, which stay libc only: it is for whoever wants a
second opinion at run time, built from source:

```
tests/xcheck/liboqs.sh          # liboqs 0.16.0, the KEMs only, into .oqs/ (needs git, cmake)
make xcheck                     # needs libssl-dev (OpenSSL 3.5 or newer)
build/pnp-xcheck -V             # names the libraries it compares with
```

It reads and writes exactly the same files as pnp. CI builds it and runs `tests/xcheck/run.sh`, which also makes
each comparison fail in turn to show the run then stops.

This follows the reasoning of the NSA's Commercial Solutions for Classified programme, which layers two independent
encryptions so that a flaw in one implementation can't expose both, and wants the layers' code bases independent.
pnp's layers are CSfC-shaped, not CSfC-approved: one author wrote both, and the algorithms aren't CNSA 2.0's
(docs/threat-model.md, "One code base").

**Identities, fingerprints in words.** An identity holds an SLH-DSA, an ECDSA P-384 and an ML-DSA-87 key pair, made
independently; its fingerprint covers all three, twice: SHAKE256 and SHA-512 of "PNP identity v3" || the three public
keys, 32 bytes of each (64 bytes). pnp shows every fingerprint twice, together: as 128 hex digits and as **40 words** from the EFF large
word list (the same 512 bits in base 7776, no shortening), easier to print, read aloud or recognise. A name is 1-64
bytes of UTF-8 text without control characters; pnp shows every name it reads with control characters as `?`, so a
name can't move the cursor or rewrite the lines around it. `--fingerprint --card` prints the block an owner
publishes:

```
PNP Remote identity: Jane Reporter
Fingerprint (v3):
  93d4 979f 012a 484d 0cd7 fa07 dfde 4bdc
  c88e 78f4 d171 07d4 7092 9d96 e60a e887
  0cdf 1d90 ba55 fbb2 1cd7 fe31 3671 5efa
  cdd5 c5a1 94ad d889 4ddf ac80 3c86 4bc2
In words:
  amaze backlog broadness demise
  proud overbill modulator gratified
  monologue gnarly gorgeous eleven
  revert filling murky delicacy
  supper unknowing trowel subject
  catalyst endearing unrefined caramel
  outthink smuggling freeware relic
  rice dorsal delouse easel
  unlucky scrabble reviver bleach
  volley delirious anatomist pushy
```

**Checking a fingerprint exactly.** `pnp --trust FILE --expect "FINGERPRINT"` compares the identity's fingerprint
with one from a second source (hex or words, pasted or typed), exactly, and refuses on any difference before asking
for `yes`; several `--expect`, from several sources, must all match. A drop owner has to publish in the open, and a
stranger has nobody to call: whoever controls the page the source downloads from can replace the identity and the
bundle together. What a source has to verify is one fingerprint, the owner's, against somewhere that page doesn't
control (a printed card, a column, a profile); everything else is signed by it. When a new identity has the name of
one you already trust but another key (a second "Jane Reporter"), pnp says so loudly, in `--trust`, `--to`,
`--bundle-info`, `--remote-verify` and when decrypting a drop package.

**Drop notices.** `pnp --drop-notice DROP.pnp-drop --identity MY.pnp-id` writes `DROP.pnp-drop.notice`, a signed
message pnp can also read: the owner's fingerprint, the current drop bundle (its ID and SHA3-256), its keys, and the
keys retired early (taken from the private drop bundle). The owner publishes it beside the bundle and makes a new
one whenever keys are retired or the bundle is replaced. `--to` reads it (beside the bundle, or `--notice FILE`):
it refuses a bundle the notice doesn't name, a notice changed after signing or signed by someone else, and today's
key if the notice says it was retired; it shows the notice's date, so an old one is visible. Without a notice, `--to`
says it couldn't check. A notice can't prove it is the latest: the owner's publishing it, and its date, do that.

**Remote v1 and v2, retired.** pnp reads one Remote version at a time. Since 0.1.1-alpha.13 it neither makes nor
reads Remote v1 files (identities, bundles, drop bundles, packages, signatures, and the upgrade statements that
carried a v1 identity's trust over to v2), and since 0.1.1-alpha.17 none of v2's. Each is refused by its magic (and
a text form by its algorithm line), with a message saying which version retired it and which pnp still reads it
(0.1.1-alpha.12 for v1, 0.1.1-alpha.16 for v2). `--remote-format` and `--upgrade-identity` are refused the same way.
The reason, first seen with v1: while pnp read both versions, a v1 file signed with the SLH-DSA key of an identity
trusted only as v2 was accepted on that key alone, so against an SLH-DSA forgery, the case v2's Ed25519 half was
there for, v1 was a way around it. Reading only the newest version means every signature pnp accepts is made with
all of its parts. There are no upgrade statements or conversions: whoever has a v2 identity makes a new one (`pnp
--remote-identity`, with new keys in all three parts), each correspondent checks its fingerprint as for any new
identity, and bundles are made again. The designs and byte layouts of both stay documented in [old/](old/), for the
record and because v3 is built on them.

## How it works

What follows is v1's design, which v3 keeps except where the sections above say otherwise (v1 and v2 themselves are
retired: pnp no longer makes or reads their files).

**Identities.** Each person makes an identity: an SLH-DSA-SHAKE-256s key pair (`NAME.pnp-id`, private;
`NAME.pnp-id.pub`, public). Its **fingerprint** is SHAKE256("PNP identity v1" || public key), 32 bytes, shown as
16 groups of 4 hex digits. All 256 bits are shown: a person compares it once, so its length costs little, and a
shortened fingerprint would be the weakest link.

**Trust.** `pnp --trust THEIR.pnp-id.pub` shows the fingerprint and trusts the identity only when you type `yes`.
Compare it with its owner first, over another channel: in person, by phone, or carry the `.pub` file on a pad from
a meeting (encrypt it with pnp at the meeting; then the only computational link left is the signature itself).
Nothing is trusted automatically. Trusted identities are kept in `$XDG_STATE_HOME/pnp/identities/`, or on the code
cylinder when one is selected ([below](#on-the-code-cylinder)).

**Key bundles.** The recipient makes a bundle of N single-use keys **for one correspondent**: `pnp
--remote-keygen N --identity MY.pnp-id --for THEIR.pnp-id.pub`. Each key is a Classic McEliece 8192128,
FrodoKEM-1344-SHAKE, ML-KEM-1024, HQC-256, sntrup1277 and ECDH P-384 key pair (about 1.4 MB public, made in a
second or two). The public bundle is
signed by its owner and names whom it's for; the private bundle stays with its owner. One bundle per correspondent:
two senders sharing a bundle would pick the same keys, and the second package couldn't be decrypted (its key was
destroyed after the first). A bundle expires after a year by default (`--expires DAYS`, or `--indefinite`): an old
bundle leaves unused keys around for longer.

**Sending.** `pnp --to BUNDLE --identity MY.pnp-id FILE...` (one file, or several in one package):

1. The bundle is checked: its owner's signature, its owner trusted, made for you, not expired.
2. The sender takes the lowest unused key and records it as used (in `$XDG_STATE_HOME/pnp/remote/`, or the code
   cylinder's `pnp-remote/spent/`; synced to disk)
   before anything is written, so no key is ever used twice, even after a crash.
3. It encapsulates to the key's three public keys, with randomness from the hardware sources (health-tested, fail
   closed, as for pads).
4. The key combiner: SHAKE256("PNP Remote v1" || the three shared secrets || the package header (bundle ID, key
   number, all three ciphertexts, the container size) || SHA3-256 of each public key) gives a ChaCha20 key, a MAC
   key and a tag pad. Every input of every KEM goes in, so recovering the file needs all three broken.
5. The file goes into a container like format 003's (a power of two, at least 1 MiB, or `--size`): its length,
   the file and zeros, encrypted with ChaCha20; pnp's one-time MAC over header and ciphertext, its tag XORed with
   the tag pad. The package reveals the size bucket, not the file's length.
6. The sender signs SHA3-512 of everything with SLH-DSA (a few seconds).

The package names no one: only the bundle ID and the key number are in the clear.

**Several files in one package.** Given more than one file, `--to` writes one package (`FIRST+N.pnp`, N being how
many more, unless `-o`) that holds them all, using one key. Their names (each file's own name, without its folder)
and sizes go inside the container, encrypted, ahead of the files: the package shows only its size bucket, not how
many files there are or what they're called. Names must all be different. The files may come from any number of
folders (each is let into the run's sandbox); whatever would stop the send (a file that can't be read, a name that
can't go in, files that don't fit `--size`) is checked before a key is taken, so a refused send costs none.
Decrypting makes a **new folder** named after the package (`report.pnp` gives `report/`), built under a hidden name
beside it and renamed into place only after the signature and the integrity check pass. A folder of that name
already there is refused, or with `-f` moved aside to `report.old-1` (never deleted). Files only: folders aren't
packed. A single file still makes the same package as before (PNPRC001), decrypted to a file.

**Receiving.** `pnp -d FILE.pnp`: the private bundle (from `-k`, beside the package, in the current folder, or in
the code cylinder's `pnp-remote/bundles/`; the interactive mode also looks at the top of each drive) says whom it was made for. The signature is checked against that
identity first; a package it didn't sign is refused before anything else happens. Then the three decapsulations,
the combiner and the integrity check; only when all pass is the output written. Then the key's slot in the private
bundle is overwritten with zeros in place, synced, and marked used. A second package for the same key is refused.
`--verify` checks a package without writing anything and keeps the key.

Overwriting in place is reliable on spinning disks. On flash and copy-on-write filesystems an old copy may survive
in blocks the drive keeps out of sight (the same caution as for courier drives, docs/group.md).

**Passphrases.** `--protect` locks a private identity or a private bundle with a passphrase, using the same
Balloon + Argon2id lock as `--protect` on a Native key (computationally secure, a second lock on top of keeping the
file safe).

**Signatures.** A remote identity can also sign things on their own, not only bundles and packages:

- **A file:** `pnp --remote-sign FILE --identity MY.pnp-id` writes `FILE.pnp-rsig`, a detached signature (29,942
  bytes). Give both; `pnp --remote-verify FILE.pnp-rsig` checks the file beside it (or name it after the
  signature).
- **A message, as text:** `--text` signs a text file (or standard input, `-`) and writes a **signed message**: the
  message as it is, then the signature in base64, between marker lines. It can be pasted into an email, a chat or
  a document. Signatures are large: a short message comes to about 41 KB of text (the SLH-DSA signature is 29,792
  bytes). `pnp --remote-verify` takes the signed message from a file, or pasted (`-`), ignores any text around it,
  checks it and prints the message.

```
-----BEGIN PNP SIGNED MESSAGE-----
Meet at the usual place.
- - a line that started with a dash
-----BEGIN PNP SIGNATURE-----
Signature: PNP Remote, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s)
Signer: Alice
Fingerprint: 3e54 8089 0b5d e73e c4fd ebad ac98 cc9c a595 5965 b454 b586 2d99 69fb 64a1 3315
Date: 2026-11-29

UE5QUkcwMDEC...
(the signature block in base64: 624 lines of 64 characters)
-----END PNP SIGNATURE-----
```

What is signed is the message's canonical form: each line without trailing spaces, tabs or carriage returns,
trailing empty lines dropped. So a message still checks out after a mail program changes its line endings or
trims its lines. Lines starting with `-` are written as `- -` so they can't be mistaken for a marker. The
readable lines (signer, fingerprint, date) are rebuilt from the signature itself when checking and must match
exactly, so what a person reads above the base64 is what was signed. Dates are UTC.

A signature checks out only if the identity that made it is one you trust (`--trust`, after comparing its
fingerprint). A valid signature from an identity you don't trust is refused with its fingerprint shown: anyone
can make an identity with any name. What is signed is a header (the kind, file or message; the date; the signer's
name and public key; the length) and SHA3-512 of the content, under the SLH-DSA context "PNP Remote signature v1".
The context keeps these signatures apart from bundle and package signatures, and the kind keeps a message's
signature from passing as a file's.

**Sharing an identity as text.** `pnp --export-identity MY.pnp-id.pub` prints the public identity as a few lines
of text (name, fingerprint, base64) to paste anywhere. Whoever receives it trusts it with `pnp --trust -` (paste,
then type `yes` after comparing the fingerprint) or `pnp --trust FILE` on the saved text. `--fingerprint`,
`--trust` and `--remote-keygen --for` take the text form wherever they take a `.pnp-id.pub` file. Text is easy to
swap in transit, so the fingerprint comparison over another channel matters as much as ever.

## Drop bundles: anyone may send, without saying who they are

A paired bundle needs the two people to know each other first: it's made **for** one correspondent. A **drop
bundle** is for people who have never been in touch. A journalist, say, publishes one: whoever trusts the
journalist's identity can send a file with it, and nothing outside the encryption says who sent it. A drop bundle
doesn't decide how files travel (a web page, a mailbox, a drive): pnp works on files only.

**Drop keys, reused within a period.** A drop bundle holds N keys, each for a period of days (7 by default): key 1 for
the first period, key 2 for the next, and so on. Everyone sending in a period uses that period's key. Reusing an
encapsulation key is what the KEMs are built for: each is designed to be IND-CCA2 secure, which means an attacker who
may have any other ciphertext for the key decrypted, including ones it made, still can't tell the key of the one it
targets from random; many packages to one key then stay secret together, with the attacker's advantage growing at most
in proportion to their number (docs/research.md). What reuse gives up is **forward secrecy within the period**: whoever
takes the private drop bundle before a key is destroyed can read every package sent with that key. So keys are rotated,
and each key's private half is destroyed a grace period after its days end (7 days by default, for packages that arrive
late), at the first pnp run after that (pnp records the private drop bundles made on that computer, in
`$XDG_STATE_HOME/pnp/drops`, or on the code cylinder made with it, in its `pnp-remote/drops`), or earlier with
`--retire-drop`. A package for a destroyed key can't be read.

The other way, a separate single-use key for each sender, fails here. Strangers can't coordinate, so two of them
can pick the same key, and the second package is then lost without its sender ever knowing.

**Making one.** `pnp --remote-drop N --identity MY.pnp-id [--days D] [--start YYYY-MM-DD] [--grace G]` writes
`NAME-drop-START-TAG.pnp-drop` (public: publish it) and the same name with `.key` (private: keep it; `--protect`
locks it). The public drop bundle carries the owner's public identity and is signed by it.

**Sending.** `pnp --to NAME-drop-....pnp-drop FILE...`, with the owner's identity trusted first (`pnp --trust`,
after checking the fingerprint against a second source: a printed card, a column, a profile; `--expect` compares
it exactly). pnp checks the drop notice beside the bundle, if there is one (above), and takes the key for
today. With no `--identity`, it makes a **new identity for this package** and signs with it:

- kept beside the package as `FILE.pnp.sender.pnp-id`, so the sender can show later that they sent it (by signing
  something with it, `--remote-sign`), or
- not kept, with `--forget-identity`, so nothing links the sender to the package.

`--identity MY.pnp-id` signs with an existing identity instead (the owner then sees its name and fingerprint).
`--reply N` adds a **reply bundle**: a paired bundle of N keys, owned by the signing identity and made for the drop's
owner, which travels inside the package. The sender keeps its private half (`FILE.pnp.reply.pnp-bundle.key`), so the
owner can answer without ever learning who the sender is.

**What's in a drop package.** Exactly what's in any v3 package (above): the sender and signature in the sealed
header, the reply bundle at the start of the contents. In the retired v1: the same header as a remote package (bundle ID,
key number, the three ciphertexts, the container size) and the same combiner, cipher and container. Inside the container, before the files: the
sender's public identity and the reply bundle. After the container: the sender's SLH-DSA signature, **encrypted**,
then the integrity tag over everything. Nothing in the clear names the sender, and the signature can't be tested
against a suspected sender's public key without decrypting first. The signature covers the header and everything
decrypted, so it belongs to this one package: the owner can't re-encrypt the signed contents to someone else as if
they had been sent to them (docs/research.md, Davis 2001).

**Receiving.** `pnp -d FILE.pnp` finds the private drop bundle (`-k`, beside the package, the current folder, the
code cylinder's `pnp-remote/bundles/`; the interactive mode also looks at the top of each drive) and checks the package: the tag and the sealed signature over the
encrypted container, before decrypting (the retired v1 decrypted first, then checked the tag, then the signature
against the identity inside). Only when all pass is anything written: the file (or folder), the sender's public identity as
`FILE.from.pnp-id.pub`, and the reply bundle as `FILE.reply.pnp-bundle` if there was one. pnp says who signed: a
trusted identity by name, otherwise "an identity you don't trust" with its name and fingerprint (anyone can pick
any name). The drop key isn't destroyed: others may still send with it. To answer, the owner trusts the sender's
identity (`pnp --trust FILE.from.pnp-id.pub`: the fingerprint pnp showed is the evidence, since there's no one to
compare it with) and sends with the reply bundle: `pnp --to FILE.reply.pnp-bundle --identity MY.pnp-id ANSWER`.

**Retiring keys early.** `pnp --retire-drop NAME.pnp-drop.key [--keys N | N-M]` destroys keys now (all live keys
by default), for example when the computer holding the private drop bundle may have been compromised. Senders still
have the public drop bundle, which stays validly signed, so the owner has to tell them: publish a new drop notice
(`pnp --drop-notice`, above), which `--to` reads and checks before sending.

[An example of a journalist's drop page](https://pnp.regulusarms.com/drop-example.html) shows how the pieces fit:
the identity and its fingerprint in hex and words, the current drop bundle, and its drop notice. The same page for
[Remote v2](https://pnp.regulusarms.com/drop-example-v2.html) and [Remote v1](https://pnp.regulusarms.com/drop-example-v1.html),
both retired, is kept for the record; their commands work only with pnp 0.1.1-alpha.16 and 0.1.1-alpha.12 and
earlier.

## On the code cylinder

The code cylinder ([code-cylinder.md](code-cylinder.md)) holds the keys, not the computer. Remote's state can live
there too, so carrying the cylinder to another computer brings the trust and the records along, and the computer's
state folder isn't used for them.

Select a cylinder with `--cylinder PATH` on any Remote command (and on `pnp -d` of a remote package), or set
`PNP_CYLINDER=PATH` once; `--cylinder` wins. The interactive mode uses the code cylinder chosen on its screen. With a
cylinder selected, everything below lives in its `pnp-remote` folder (folders 700, files 600), and the computer's
`$XDG_STATE_HOME/pnp` isn't used for it (only its drop list is still swept, for drop bundles made without a
cylinder):

```
/media/$USER/KEYS/
└── pnp-remote/
    ├── me/        NAME.pnp-id                 your private identities
    ├── trusted/   FINGERPRINT.pnp-id.pub      identities you trust (--trust)
    ├── bundles/   *.pnp-bundle.key            your private bundles and private drop bundles
    │              *.pnp-drop.key
    ├── spent/     BUNDLEID                    the keys you have sent with, one byte per key
    └── drops                                  drop bundles to destroy when their time is over
```

- **New private files go to the cylinder.** `--remote-identity` writes `NAME.pnp-id` to `me/`, `--remote-keygen` and
  `--remote-drop` write the private bundle to `bundles/`; the public halves, which you hand out, go to the current
  folder. `--to` with a drop bundle keeps the new identity that signed (`OUT.sender.pnp-id`) in `me/` and a reply
  bundle's private half in `bundles/`. `-o` still puts both halves where you say.
- **Bare names are found there.** `--identity Alice` (or `Alice.pnp-id`) is `me/Alice.pnp-id` when there's no such
  file in the current folder; the same for `--fingerprint`, `--export-identity`, and `--retire-drop` and
  `--drop-notice` with a private drop bundle (from `bundles/`). Decrypting finds the private bundle in `bundles/`.
- **Without a cylinder nothing changes:** the computer's state folder is used, as before. The two are never merged:
  an identity trusted on the computer isn't trusted when a cylinder is selected, and the other way round. To move
  to the cylinder, trust your correspondents again with it selected (compare the fingerprints again, or use
  `--expect` with fingerprints you kept).
- **The cylinder may be mounted anywhere.** The drop list names files on the cylinder relative to it, so a drop key
  whose time is over is destroyed at the first run that names the cylinder, wherever it's mounted. While it isn't
  plugged in, nothing can destroy those keys; decrypting still refuses a key whose time is over.
- **A swapped drive is said loudly.** As in the interactive mode, pnp remembers each cylinder by its filesystem UUID
  on the computer (`~/.local/state/pnp/drives`, the one thing kept there, per computer on purpose), and warns when a
  drive with a known name has a UUID it hasn't seen under that name.
- **Anyone holding the unlocked drive can change the trust.** A file dropped into `trusted/` is trusted. Before, the
  same took the user's account on the computer. The cylinder's protection is custody and its encryption (LUKS2,
  [code-cylinder.md](code-cylinder.md)), as for the keys on it ([threat-model.md](threat-model.md), #8).
- **Never restore an old copy.** A backup copied back un-spends keys (`spent/`) and brings back destroyed keys: keep a
  second cylinder as a second live one, never as an old copy to restore, as for groups.

## Commands

```
pnp --remote-identity NAME [--protect]                 # NAME.pnp-id + NAME.pnp-id.pub; prints the fingerprint
pnp --trust THEIR.pnp-id.pub [--expect FP]...           # after comparing the fingerprint, type yes
pnp --fingerprint FILE [--card]                         # an identity's or a bundle owner's fingerprint, hex and words
pnp --remote-keygen N --identity MY.pnp-id --for THEIR.pnp-id.pub [--expires DAYS | --indefinite] [--protect]
pnp --to BUNDLE --identity MY.pnp-id [--size N] [--reply N] FILE  # FILE.pnp, a signed remote package
pnp --to BUNDLE --identity MY.pnp-id A B C              # A+2.pnp: three files in one package (-o to name it)
pnp -d FILE.pnp [-k NAME.pnp-bundle.key]                # decrypt; the key is destroyed after
pnp --verify FILE.pnp                                   # check only; the key is kept
pnp --bundle-info FILE                                  # owner, recipient, expiry, keys left
pnp --remote-sign FILE --identity MY.pnp-id             # FILE.pnp-rsig, a detached signature
pnp --remote-sign FILE --identity MY.pnp-id --text      # FILE.pnp-rsig.txt, a signed message (FILE - : stdin to stdout)
pnp --remote-verify SIGNATURE [FILE]                    # a .pnp-rsig and its file, or a signed message (- : pasted)
pnp --export-identity MY.pnp-id.pub [-o FILE]           # the public identity as text
pnp --trust -                                           # paste someone's identity text, then type yes
pnp --remote-drop N --identity MY.pnp-id [--days D] [--start DATE] [--grace G] [--protect]
                                                        # a drop bundle: NAME-drop-START-TAG.pnp-drop (+ .key)
pnp --to DROP.pnp-drop [--identity MY.pnp-id | --forget-identity] [--reply N] [--notice FILE] FILE...
                                                        # a drop package (signed by a new identity unless --identity)
pnp --retire-drop NAME.pnp-drop.key [--keys N|N-M]      # destroy drop keys now
pnp --drop-notice DROP.pnp-drop --identity MY.pnp-id    # DROP.pnp-drop.notice: current bundle, retired keys
pnp ... --cylinder PATH                                 # any of these (and -d): the state on that code cylinder
```

In the interactive mode, **R** opens the remote screen: send the file under the cursor (or the files selected with
Space, in one package) with a bundle, make an
identity, trust one (from a file, or pasted text), make a bundle, sign the file under the cursor, **write a
message and sign it**, check a signed message by pasting it, and share your public identity as text. A signed
message or a shared identity is shown on a screen with three ways to take it: `c` hands it to the terminal's
clipboard (the OSC 52 escape sequence: xterm, kitty, WezTerm, foot, iTerm2, Windows Terminal and others; some
terminals refuse it, then nothing happens), `w` saves it to a file, and `p` prints it on the plain screen to select
with the mouse. Enter on a remote package decrypts it after the warning screen; Enter on a signature or a signed
message checks it; Enter on an identity (a file or its text) or a bundle shows its fingerprint or details. The
remote screen also makes drop bundles, retires drop keys and makes a drop notice. A retired v1 or v2 file is listed as
"Remote (retired)", and Enter on it only says so, and which pnp still reads it. Trusting an identity asks whether you have its
fingerprint from a second source and, if so, compares it exactly. Sending with a drop bundle asks whom to sign as (a
new identity, kept or not, or one of yours), and whether to include a reply bundle. With a code cylinder chosen,
the remote screen keeps everything on it ([above](#on-the-code-cylinder)): its pickers list the cylinder's
identities and private bundles first, marked "(on the code cylinder)", then the folder you're browsing; choosing
whom a bundle is for also lists the identities you trust there, by name. Without one, they list the browsed folder
only, and new files are written there.

## What it rests on

[remote-design.md](remote-design.md) explains, with the maths, how each layer below holds up as computational
security degrades.

- The KEMs: Classic McEliece 8192128 (random binary Goppa codes), FrodoKEM-1344-SHAKE (plain Learning With
  Errors), ML-KEM-1024 (Module-LWE, FIPS 203), HQC-256 (random quasi-cyclic codes; the HQC team's specification of
  2026-10-12, FIPS 207 not yet published), sntrup1277 (Streamlined NTRU Prime, round-3 specification) and ECDH
  P-384 (SP 800-56A, used as a KEM with an ephemeral sender key), in two layers. Secrecy holds while at least one of
  them stays unbroken and its layer's combiner (SHAKE256 inside, BLAKE2b outside) behaves like a good hash. Classic
  McEliece is weaker than it was taken to be: structural attacks published in 2026 estimate key recovery well below
  its claimed level, though none is practical or has been run at full size ([remote-design.md](remote-design.md)
  section 3.1). NTRU Prime isn't a NIST standard; pnp implements the 2020 specification as it stands.
- ECDSA P-384 (FIPS 186-5, RFC 6979 nonces hedged with fresh bytes, low s), ML-DSA-87 (FIPS 204) and
  SLH-DSA-SHAKE-256s (FIPS 205): every signature (on bundles, packages, files and messages) is made with all three,
  all three must verify, and forging needs all three broken. All three are stateless: SLH-DSA's bound is 2^64
  signatures per key.
- ChaCha20 (inner) and a keyed-BLAKE2b keystream (outer) for the file, each keyed once per package.
- The integrity checks: the inner layer's Wegman-Carter MAC and the outer layer's keyed BLAKE2b tag, each with its
  key from its layer's combiner (so each is only as strong as its combiner's secrecy).
- Trust: the fingerprint comparison. A swapped `.pub` file that you trust without comparing defeats everything.
- Single use: the sender's record and the recipient's slot destruction, which two pnp runs using the same private
  bundle do one after the other (a lock on the file). Copying a private bundle before a slot is destroyed keeps that
  key alive in the copy. If the key can't be destroyed after decrypting, the plaintext is kept and pnp prints a
  SECURITY WARNING (decrypting again with `-f` destroys it once the file can be written); a private bundle pnp can't
  write to is refused before decrypting.
- Drop keys: IND-CCA2 security of the KEMs (reuse within a period), destruction on time (it happens at a pnp
  run on the computer that made the drop bundle, so a copy elsewhere keeps the keys), and the owner's identity
  checked against a second source before sending.
- Every computer involved behaves honestly while pnp runs (docs/threat-model.md).

The implementations are pnp's own, in C with libc only, and agree byte for byte with OpenSSL 3.5 (SLH-DSA, ML-KEM,
ML-DSA-87, P-384) and liboqs 0.16 (FrodoKEM, ML-KEM, Classic McEliece, and sntrup761, which runs pnp's sntrup1277
code with the smaller parameters) on the test vectors in tests/, and HQC-256 with the HQC team's reference
implementation (its 100 known-answer vectors and its Reed-Solomon vectors); SHA-512, SHA-384, P-384 and ML-DSA agree with
FIPS 180-4's, RFC 6979's and Python's hashlib and `cryptography` package (OpenSSL). Known answers for both layers' combiners and the outer keystream come from hashlib
(tests/remote_vectors.py). The cross-check build (above) compares every result with liboqs and OpenSSL at run time.
Sources: docs/research.md.
