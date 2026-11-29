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
| PNP Remote | Three key encapsulations combined, single-use keys, signed packages. | COMPUTATIONAL SECURITY |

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

**Sending.** `pnp --to BUNDLE --identity MY.pnp-id FILE`:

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

## Commands

```
pnp --remote-identity NAME [--protect]                 # NAME.pnp-id + NAME.pnp-id.pub; prints the fingerprint
pnp --trust THEIR.pnp-id.pub                            # after comparing the fingerprint, type yes
pnp --fingerprint FILE                                  # an identity's or a bundle owner's fingerprint
pnp --remote-keygen N --identity MY.pnp-id --for THEIR.pnp-id.pub [--expires DAYS | --indefinite] [--protect]
pnp --to BUNDLE --identity MY.pnp-id [--size N] FILE   # FILE.pnp, a signed remote package
pnp -d FILE.pnp [-k NAME.pnp-bundle.key]                # decrypt; the key is destroyed after
pnp --verify FILE.pnp                                   # check only; the key is kept
pnp --bundle-info FILE                                  # owner, recipient, expiry, keys left
```

In the interactive mode, **R** opens the remote screen: send the file under the cursor with a bundle, make an
identity, trust one, make a bundle. Enter on a remote package decrypts it after the warning screen; Enter on an
identity or bundle shows its fingerprint or details.

## What it rests on

- The three KEMs: Classic McEliece 8192128 (random binary Goppa codes), FrodoKEM-1344-SHAKE (plain Learning With
  Errors) and ML-KEM-1024 (Module-LWE, FIPS 203). Secrecy holds while at least one of them stays unbroken and the
  combiner (SHAKE256) behaves like a good hash.
- SLH-DSA-SHAKE-256s (FIPS 205): signatures hold while SHAKE256 does.
- ChaCha20 for the file, keyed once per package.
- The integrity check: pnp's Wegman-Carter MAC, with its key from the combiner (so here it is only as strong as
  the combiner's secrecy).
- Trust: the fingerprint comparison. A swapped `.pub` file that you trust without comparing defeats everything.
- Single use: the sender's record and the recipient's slot destruction. Copying a private bundle before a slot is
  destroyed keeps that key alive in the copy.
- Every computer involved behaves honestly while pnp runs (docs/threat-model.md).

The implementations are pnp's own, in C with libc only, and agree byte for byte with OpenSSL 3.5 (SLH-DSA, ML-KEM)
and liboqs 0.16 (FrodoKEM, ML-KEM, Classic McEliece) on the test vectors in tests/. Sources: docs/research.md.
