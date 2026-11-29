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
| PNP Remote | Three key encapsulations combined, single-use keys, signed packages. Drop bundles: keys anyone may send with, one per period. | COMPUTATIONAL SECURITY |

Native's guarantee holds when the pad is uniformly random, at least as long as the file, never reused, kept secret
in transit and in storage, and the computers at both ends aren't compromised.

Every remote file has its own magic (docs/format.md), so no remote package can be mistaken for a Native ciphertext,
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
| Three key encapsulations from two unrelated kinds of hard problem (decoding random codes; lattices, plain and module) | One mathematical breakthrough isn't enough: recovering a key needs all three broken |
| Single-use keys: each key opens one package and is then destroyed | No amortisation: each package is its own independent problem; breaking one key opens one file |
| Each key generated from its own randomness (its own code, its own lattice) | No precomputation shared across keys |
| An unstructured lattice (FrodoKEM) beside a structured one (ML-KEM) | A hedge against attacks that use ring or module structure |
| Hash-based signatures (SLH-DSA) | Forging needs a break of the hash function, not of any number-theoretic problem |
| Drop keys rotated every period (a week by default), private halves destroyed after it | Limits what one stolen or broken drop key opens to one period's packages (a drop key gives up single use, see below) |

Costs that would fall only on the user (slow key generation for its own sake, cipher cascades on the file itself)
are left out.

## How it works

**Identities.** Each person makes an identity: an SLH-DSA-SHAKE-256s key pair (`NAME.pnp-id`, private;
`NAME.pnp-id.pub`, public). Its **fingerprint** is SHAKE256("PNP identity v1" || public key), 32 bytes, shown as
16 groups of 4 hex digits. All 256 bits are shown: a person compares it once, so its length costs little, and a
shortened fingerprint would be the weakest link.

**Trust.** `pnp --trust THEIR.pnp-id.pub` shows the fingerprint and trusts the identity only when you type `yes`.
Compare it with its owner first, over another channel: in person, by phone, or carry the `.pub` file on a pad from
a meeting (encrypt it with pnp at the meeting; then the only computational link left is the signature itself).
Nothing is trusted automatically. Trusted identities are kept in `$XDG_STATE_HOME/pnp/identities/`.

**Key bundles.** The recipient makes a bundle of N single-use keys **for one correspondent**: `pnp
--remote-keygen N --identity MY.pnp-id --for THEIR.pnp-id.pub`. Each key is a Classic McEliece 8192128, a
FrodoKEM-1344-SHAKE and an ML-KEM-1024 key pair (about 1.4 MB public, made in a second or two). The public bundle is
signed by its owner and names whom it's for; the private bundle stays with its owner. One bundle per correspondent:
two senders sharing a bundle would pick the same keys, and the second package couldn't be decrypted (its key was
destroyed after the first). A bundle expires after a year by default (`--expires DAYS`, or `--indefinite`): an old
bundle leaves unused keys around for longer.

**Sending.** `pnp --to BUNDLE --identity MY.pnp-id FILE...` (one file, or several in one package):

1. The bundle is checked: its owner's signature, its owner trusted, made for you, not expired.
2. The sender takes the lowest unused key and records it as used (in `$XDG_STATE_HOME/pnp/remote/`, synced to disk)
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
many files there are or what they're called. Names must all be different; the files are checked before a key is
taken. Decrypting makes a **new folder** named after the package (`report.pnp` gives `report/`), built under a
hidden name beside it and renamed into place only after the signature and the integrity check pass. A folder of
that name already there is refused, or with `-f` moved aside to `report.old-1` (never deleted). Files only: folders
aren't packed. A single file still makes the same package as before (PNPRC001), decrypted to a file.

**Receiving.** `pnp -d FILE.pnp`: the private bundle (from `-k`, beside the package, or in the current folder; the
interactive mode also looks on the code cylinder) says whom it was made for. The signature is checked against that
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

**Drop keys, reused within a period.** A drop bundle holds N keys, each for a period of days (7 by default): key 1
for the first period, key 2 for the next, and so on. Everyone sending in a period uses that period's key. Reusing
an encapsulation key is what the three KEMs are built for: each is designed to be IND-CCA2 secure, which means
many messages to one key stay secret. What reuse gives up is **forward secrecy within the period**: whoever takes
the private drop bundle before a key is destroyed can read every package sent with that key. So keys are rotated,
and each key's private half is destroyed a grace period after its days end (7 days by default, for packages that
arrive late), at the first pnp run after that (pnp records the private drop bundles made on that computer, in
`$XDG_STATE_HOME/pnp/drops`), or earlier with `--retire-drop`. A package for a destroyed key can't be read.

The other way, a separate single-use key for each sender, fails here. Strangers can't coordinate, so two of them
can pick the same key, and the second package is then lost without its sender ever knowing.

**Making one.** `pnp --remote-drop N --identity MY.pnp-id [--days D] [--start YYYY-MM-DD] [--grace G]` writes
`NAME-drop-START-TAG.pnp-drop` (public: publish it) and the same name with `.key` (private: keep it; `--protect`
locks it). The public drop bundle carries the owner's public identity and is signed by it.

**Sending.** `pnp --to NAME-drop-....pnp-drop FILE...`, with the owner's identity trusted first (`pnp --trust`,
after checking the fingerprint against a second source: a printed card, a column, a profile). pnp takes the key for
today. With no `--identity`, it makes a **new identity for this package** and signs with it:

- kept beside the package as `FILE.pnp.sender.pnp-id`, so the sender can show later that they sent it (by signing
  something with it, `--remote-sign`), or
- not kept, with `--forget-identity`, so nothing links the sender to the package.

`--identity MY.pnp-id` signs with an existing identity instead (the owner then sees its name and fingerprint).
`--reply N` adds a **reply bundle**: a paired bundle of N keys, owned by the signing identity and made for the drop's
owner, which travels inside the package. The sender keeps its private half (`FILE.pnp.reply.pnp-bundle.key`), so the
owner can answer without ever learning who the sender is.

**What's in a drop package.** The same header as a remote package (bundle ID, key number, the three ciphertexts,
the container size) and the same combiner, cipher and container. Inside the container, before the files: the
sender's public identity and the reply bundle. After the container: the sender's SLH-DSA signature, **encrypted**,
then the integrity tag over everything. Nothing in the clear names the sender, and the signature can't be tested
against a suspected sender's public key without decrypting first. The signature covers the header and everything
decrypted, so it belongs to this one package: the owner can't re-encrypt the signed contents to someone else as if
they had been sent to them (docs/research.md, Davis 2001).

**Receiving.** `pnp -d FILE.pnp` finds the private drop bundle (`-k`, beside the package, the current folder; the
interactive mode also looks on the code cylinder), decrypts, checks the tag, then checks the signature against the
identity inside. Only when all pass is anything written: the file (or folder), the sender's public identity as
`FILE.from.pnp-id.pub`, and the reply bundle as `FILE.reply.pnp-bundle` if there was one. pnp says who signed: a
trusted identity by name, otherwise "an identity you don't trust" with its name and fingerprint (anyone can pick
any name). The drop key isn't destroyed: others may still send with it. To answer, the owner trusts the sender's
identity (`pnp --trust FILE.from.pnp-id.pub`: the fingerprint pnp showed is the evidence, since there's no one to
compare it with) and sends with the reply bundle: `pnp --to FILE.reply.pnp-bundle --identity MY.pnp-id ANSWER`.

**Retiring keys early.** `pnp --retire-drop NAME.pnp-drop.key [--keys N | N-M]` destroys keys now (all live keys
by default), for example when the computer holding the private drop bundle may have been compromised. Senders still
have the public drop bundle, which stays validly signed, so the owner has to tell them: publish a new drop bundle,
and say which keys are retired (`pnp --remote-sign --text` makes a signed statement). pnp doesn't read such
statements yet: a format it could check before sending is planned (TODO.md).

[An example of a journalist's drop page](https://pnp.regulusarms.com/drop-example.html) shows how the pieces fit:
the identity and its fingerprint, the current drop bundle, and a signed statement.

## Commands

```
pnp --remote-identity NAME [--protect]                 # NAME.pnp-id + NAME.pnp-id.pub; prints the fingerprint
pnp --trust THEIR.pnp-id.pub                            # after comparing the fingerprint, type yes
pnp --fingerprint FILE                                  # an identity's or a bundle owner's fingerprint
pnp --remote-keygen N --identity MY.pnp-id --for THEIR.pnp-id.pub [--expires DAYS | --indefinite] [--protect]
pnp --to BUNDLE --identity MY.pnp-id [--size N] FILE   # FILE.pnp, a signed remote package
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
pnp --to DROP.pnp-drop [--identity MY.pnp-id | --forget-identity] [--reply N] FILE...
                                                        # a drop package (signed by a new identity unless --identity)
pnp --retire-drop NAME.pnp-drop.key [--keys N|N-M]      # destroy drop keys now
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
remote screen also makes drop bundles and retires drop keys; sending with a drop bundle asks whom to sign as (a new
identity, kept or not, or one of yours) and whether to include a reply bundle.

## What it rests on

[remote-design.md](remote-design.md) explains, with the maths, how each layer below holds up as computational
security degrades.

- The three KEMs: Classic McEliece 8192128 (random binary Goppa codes), FrodoKEM-1344-SHAKE (plain Learning With
  Errors) and ML-KEM-1024 (Module-LWE, FIPS 203). Secrecy holds while at least one of them stays unbroken and the
  combiner (SHAKE256) behaves like a good hash.
- SLH-DSA-SHAKE-256s (FIPS 205): signatures (on bundles, packages, files and messages) hold while SHAKE256 does.
  It is stateless: one identity can sign as often as needed (the standard's bound is 2^64 signatures per key).
- ChaCha20 for the file, keyed once per package.
- The integrity check: pnp's Wegman-Carter MAC, with its key from the combiner (so here it is only as strong as
  the combiner's secrecy).
- Trust: the fingerprint comparison. A swapped `.pub` file that you trust without comparing defeats everything.
- Single use: the sender's record and the recipient's slot destruction. Copying a private bundle before a slot is
  destroyed keeps that key alive in the copy.
- Drop keys: IND-CCA2 security of the three KEMs (reuse within a period), destruction on time (it happens at a pnp
  run on the computer that made the drop bundle, so a copy elsewhere keeps the keys), and the owner's identity
  checked against a second source before sending.
- Every computer involved behaves honestly while pnp runs (docs/threat-model.md).

The implementations are pnp's own, in C with libc only, and agree byte for byte with OpenSSL 3.5 (SLH-DSA, ML-KEM)
and liboqs 0.16 (FrodoKEM, ML-KEM, Classic McEliece) on the test vectors in tests/. Sources: docs/research.md.
