# PNP Remote file formats

The files of [remote.md](remote.md): computationally secure only, each with its own magic so that none is ever
taken for a Native file, and none of one version for the other. Numbers are little-endian; days are
counted from 1970-01-01 (UTC). Labels are UTF-8, 1-64 bytes, zero-padded, with no NUL inside; pnp makes them
without control characters (C0, DEL, C1) and shows any it reads with those as `?`.

- [Remote v2](#remote-v2) (`PNP...002`, since 0.1.1-alpha.11, the only version since 0.1.1-alpha.13): four key
  encapsulations, composite signatures, the sender sealed inside every package.
- [Remote v1, retired](#remote-v1-retired) (`PNP...001`): written and read up to 0.1.1-alpha.12. Since
  0.1.1-alpha.13 pnp recognises these files only by their magic, to refuse them with the reason; their layouts are
  kept here for the record, and because v2's are described from them.
- [Magics](#magics), [state files](#state-files) and [suite names](#suite-names), for both.

## Remote v2

### Primitives and hashes

| Name | Definition |
| --- | --- |
| SHA3-256, SHA3-512, SHAKE256 | FIPS 202 |
| SLH-DSA | SLH-DSA-SHAKE-256s, FIPS 205, pure signing with a context string, hedged |
| Ed25519 | RFC 8032 section 5.1, pure (no prehash, no context of its own), deterministic; verified strictly (below) |
| X25519 | RFC 7748 section 5; private keys clamped as the RFC says, 32 random bytes each |
| Classic McEliece, FrodoKEM, ML-KEM | as in v1 (below), with v1's private-key layouts |
| ChaCha20 | RFC 8439, a 32-byte key and a 12-byte nonce: nonce *k* is LE32(*k*) followed by eight zero bytes |
| MAC | pnp's Wegman-Carter MAC mod 2^127 - 1 ([format.md](format.md#the-integrity-check)), the key's halves with their top bits cleared |

**Ed25519, strictly:** S must be below L; the public key A must be a canonical encoding (y < p) of a point on the
curve, and not x = 0 with the sign bit set; A must not be of small order ([8]A is not the identity); the equation is
the cofactorless [S]B = R + [k]A, checked by encoding [S]B - [k]A and comparing it with R byte for byte (so a
non-canonical R never matches). Only pnp makes and checks these signatures, so agreement with other verifiers on
edge cases doesn't matter; strictness removes malleability.

**X25519:** a shared secret of all zeros (a public key of low order, on the curve or its twist: RFC 7748 section
6.1) is refused, by the sender (and a bundle reader refuses a bundle with any such key) and by the receiver.

### Composite signatures

Every v2 signature, for a context string *ctx* and a message *m* (what is signed; each file below says what that
is), uses two digests of *m*, from two hash families:

```
D = SHA3-512(m) || SHA-512(m)                         128 bytes
E = Ed25519.sign(sk_E, "PNP composite v2" || LEN8(ctx) || ctx || D)
S = SLH-DSA.sign(sk_S, SHA3-512(m), context = ctx)
signature = E (64) || S (29,792)                      29,856 bytes
```

A verifier checks both and refuses if either fails. Ed25519 signs both digests, so a forgery of that half needs a
collision in SHA3-512 *and* in SHA-512 (concatenation keeps collision resistance while either hash has it:
[research.md](research.md#hash-combiners)), or a break of Ed25519 or SHA-512 itself. SLH-DSA is built from SHAKE256
throughout, so its half signs the SHA3-512 digest alone. Until 0.1.1-alpha.13 Ed25519 signed "PNP composite v2" ||
LEN8(ctx) || ctx || SHA3-512(m); such signatures no longer verify (v2 files made before 0.1.1-alpha.14 aren't
read). The contexts, one per kind of file, are "PNP Remote bundle v2",
"PNP Remote drop bundle v2", "PNP Remote package v2" and "PNP Remote signature v2" (and "PNP identity upgrade v2",
retired with v1); no v1 context ends in "v2", so no v1 signature passed for a v2 one or the other way round.

### Identities

**Identity, public** (`NAME.pnp-id.pub`, 173 bytes):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPIK002` |
| 8 | 4 | created (days) |
| 12 | 1 | label length (1-64) |
| 13 | 64 | label |
| 77 | 64 | SLH-DSA public key (PK.seed, PK.root) |
| 141 | 32 | Ed25519 public key |

**Identity, private** (`NAME.pnp-id`, 0600, 237 bytes): `PNPIS002`, the same fields with the 128-byte SLH-DSA
private key (SK.seed, SK.prf, PK.seed, PK.root) at 77 and the 32-byte Ed25519 seed (RFC 8032's private key) at 205.
Locked: `PNPIP002`, the 52-byte protection block ([format.md](format.md#protected-keys)), then everything after
the magic under ChaCha20 (the protection key, nonce 0): 289 bytes. The two private keys are independent: each comes
from its own bytes of pnp's random sources.

**Fingerprint (v2):** 64 bytes, from two hash families side by side, with I = "PNP identity v2" || SLH-DSA public
key || Ed25519 public key:

```
fingerprint = SHAKE256(I, 32 bytes) || the first 32 bytes of SHA-512(I)
```

Shown as 32 groups of 4 hex digits. A second identity with someone's fingerprint, or two identities with one, has
to match both halves, so it needs a second preimage (or a collision) in SHAKE256 *and* in SHA-512 truncated to 256
bits; with one of the two hashes broken outright, the other still stands at its full 256-bit strength
([remote.md](remote.md#remote-v2-hard-to-trace-hard-to-fake-hard-to-break)). Up to 0.1.1-alpha.13 the fingerprint was the SHAKE256 half
alone (32 bytes, 20 words); identities trusted then are filed under that half (see [state files](#state-files)).

**In words:** the same 64 bytes as a big-endian number written in base 7776, most significant digit first, as
exactly 40 digits (leading zeros kept); digit *d* is line *d*, counting from 0, of the EFF large word list
(`data/eff_large_wordlist.txt`: `abacus` is 0, `zoom` 7775). 7776^40 > 2^512, so all 512 bits are kept and the
first word is always among the first 245. Reading: 128 hex digits (spaces allowed), or words separated by any
whitespace, any case, each in the list, exactly 40, and the value below 2^512. v1 fingerprints (32 bytes) were
written in 20 words the same way.

**Upgrade statement** (`NAME.pnp-id-upgrade`, 30,178 bytes; retired with v1 in 0.1.1-alpha.13, refused by its
magic since):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPIU002` |
| 8 | 141 | the v1 public identity (`PNPIK001`) |
| 149 | 173 | the v2 public identity (`PNPIK002`); its SLH-DSA key must equal the v1 one's |
| 322 | 29,856 | composite signature, context "PNP identity upgrade v2", of SHA3-512(bytes 0-321) (the form before 0.1.1-alpha.14) |

The SLH-DSA half is made with the key both identities share, so the v1 identity signs the upgrade; the Ed25519 half
shows that whoever made it holds the new key. `--trust` took the v2 identity without a new fingerprint check only
when the v1 identity it named was already trusted.

### Key sets, bundles and drop bundles

**Key set:** Classic McEliece 8192128 public key (1,357,824), FrodoKEM-1344-SHAKE (21,520), ML-KEM-1024 (1,568),
X25519 (32): 1,380,944 bytes.

**Slot:** SHA3-256 of the first three public keys (96), the Classic McEliece private key (17,704, pnp's layout as
in v1), FrodoKEM (43,088), ML-KEM (3,168), the X25519 private key (32): 64,088 bytes. The X25519 public key isn't
stored; it is X25519(private key, 9).

**Key bundle, public** (`*.pnp-bundle`):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRB002` |
| 8 | 16 | bundle ID (random) |
| 24 | 4 | created (days) |
| 28 | 4 | expires (days; 0: never) |
| 32 | 4 | N, the number of keys (1-1000) |
| 36 | 64 | the owner's SLH-DSA public key |
| 100 | 32 | the owner's Ed25519 public key |
| 132 | 1 + 64 | the owner's label (length, then label) |
| 197 | 64 | the v2 fingerprint of the identity it's for |
| 261 | 27 | reserved (0) |
| 288 | N x 1,380,944 | key sets |
| end - 29,856 | 29,856 | composite signature, "PNP Remote bundle v2", of everything before it |

**Drop bundle, public** (`*.pnp-drop`): key *i* (from 0) is for days start + *i* x D to start + (*i* + 1) x D - 1.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRD002` |
| 8 | 16 | bundle ID (random) |
| 24 | 4 | created (days) |
| 28 | 4 | start: key 0's first day (days) |
| 32 | 4 | D, each key's days (1-366) |
| 36 | 4 | N (1-1000) |
| 40 | 64 | the owner's SLH-DSA public key |
| 104 | 32 | the owner's Ed25519 public key |
| 136 | 1 + 64 | the owner's label |
| 201 | 4 | grace: days each key's private half is kept after its days end (0-365) |
| 205 | 83 | reserved (0) |
| 288 | N x 1,380,944 | key sets |
| end - 29,856 | 29,856 | composite signature, "PNP Remote drop bundle v2", of everything before it |

Until 0.1.1-alpha.13 both headers were 256 bytes (a paired bundle's "for" fingerprint 32 bytes at 197).

**Key bundle, private** (`*.pnp-bundle.key`, 0600):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRS002` (`PNPRP002`: locked) |
| 8 | 16 | bundle ID |
| 24 | 4 | N |
| 28 | 4 | expires (days; 0: never) |
| 32 | 64 | the v2 fingerprint of the identity it's for (whose signatures packages must carry) |
| 96 | 52 | locked only: the protection block |
| then | N | state bytes: 0 unused, 1 used (its slot is zeros) |
| then | N x 64,088 | slots |

**Drop bundle, private** (`*.pnp-drop.key`, 0600): `PNPRK002` (locked `PNPRL002`), bundle ID (16), N (4), start
(4), D (4), grace (4), zeros to 96 bytes; then as above (protection block when locked, N state bytes: 0 live, 1
destroyed; slots). Locked, slot *i* (from 0) is under ChaCha20 with the protection key and nonce LE32(*i* + 1).
Until 0.1.1-alpha.13 both private headers were 64 bytes (v1's layout below, the fingerprint 32 bytes).

**Reading a bundle:** the magic picks the version and kind; N, D, grace and the label within their ranges; the file
exactly 288 + N x 1,380,944 + 29,856 bytes; the composite signature; then every key set's X25519 key not of low
order. Any failure refuses the whole bundle.

### Packages

One layout and one magic, `PNPRE002`, for packages sent with a bundle made for one person and for drop packages:
an observer sees a header, a container and tags of the same size either way. Since 0.1.1-alpha.15 every package is
in **two layers**, one inside the other, each with its own keys, cipher and tags ([remote.md](remote.md), "Two
layers"); packages made by 0.1.1-alpha.14 and earlier (one layer, 16 bytes shorter) are refused with a note saying
so.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRE002` |
| 8 | 16 | bundle ID |
| 24 | 4 | key number (from 0) |
| 28 | 208 | Classic McEliece ciphertext |
| 236 | 21,696 | FrodoKEM ciphertext |
| 21,932 | 1,568 | ML-KEM ciphertext |
| 23,500 | 32 | X25519 ephemeral public key |
| 23,532 | 8 | n, the container size (a power of two from 1 MiB, or `--size`; at most 256 GiB) |
| 23,540 | 30,018 | the sealed signature header, encrypted by the inner layer, then the outer (each its stream's nonce 1) |
| 53,558 | 16 | the inner layer's tag on the sealed header |
| 53,574 | 16 | the outer layer's tag on the sealed header |
| 53,590 | n - 32 | the container: the contents' length (8), the contents, zeros; encrypted by the inner layer, then the outer (nonce 0) |
| 53,558 + n | 16 | the inner layer's tag |
| 53,574 + n | 16 | the outer layer's tag |

The package is n + 53,590 bytes. Bytes 0-23,539 are the clear header. (Until 0.1.1-alpha.14 there was one layer:
one tag on the sealed header and one on the container, n + 53,574 bytes. Until 0.1.1-alpha.13 there was no
sealed header's tag.)

**Sealed signature header** (30,018 bytes before encryption):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 1 | kind: 1 one file, 2 several files |
| 1 | 64 | the sender's SLH-DSA public key |
| 65 | 32 | the sender's Ed25519 public key |
| 97 | 1 + 64 | the sender's label (length, then label, zero-padded) |
| 162 | 29,856 | composite signature, "PNP Remote package v2", of *m* below |

*m* = clear header (23,540 bytes) || sealed header bytes 0-161 as they are before encryption || the container
(n - 32 bytes) **as it is in the file** (both layers' encryption): the composite signs its two digests D.

**Contents** (inside the container, after its 8-byte length field; the length is at most n - 40):

| Offset (in the contents) | Length | Field |
| --- | --- | --- |
| 0 | 8 | R, the reply bundle's length (0: none; otherwise a whole v2 public bundle, at most 1,000 keys) |
| 8 | R | a public key bundle made by the sender for the recipient |
| 8 + R | | kind 1: the file; kind 2: the list of files and the files, as in a v1 package with several files |

**The inner layer** (FrodoKEM and ML-KEM; SHA-3, ChaCha20 and pnp's one-time MAC):

```
ChaCha20 key (32) || MAC key (32) || tag pad (16) || sealed MAC key (32) || sealed tag pad (16) = SHAKE256_128(
    "PNP Remote v2 inner" || ss_FrodoKEM || ss_ML-KEM
    || clear header (bytes 0-23,539: every ciphertext, the ephemeral X25519 key, n)
    || SHA3-256(pk_FrodoKEM) || SHA3-256(pk_ML-KEM))
```

Each MAC key's halves have their top bits cleared (a key with a half equal to 2^127 - 1 is refused, chance 2^-125 in
all). ChaCha20 (RFC 8439, 32-bit block counter from 0): nonce 0 (as 12 bytes: 0, then zeros) for the container,
nonce 1 for the sealed header. Inner tag on the sealed header = MAC(sealed MAC key; the sealed header as the inner
layer encrypted it) XOR sealed tag pad. Inner tag = MAC(MAC key; clear header || the container as the inner layer
encrypted it || the sealed header as the inner layer encrypted it) XOR tag pad.

**The outer layer** (Classic McEliece and X25519; BLAKE2b only, no SHA-3 past the KEMs themselves):

```
prk = BLAKE2b-512("PNP Remote v2 outer" || ss_McEliece || ss_X25519
    || clear header (bytes 0-23,539) || SHA3-256(pk_McEliece) || pk_X25519)
stream key = BLAKE2b-256(key = prk, "stream")
tag key = BLAKE2b-256(key = prk, "tag")
sealed tag key = BLAKE2b-256(key = prk, "sealed tag")
```

BLAKE2b is RFC 7693's, keyed as section 2.5 says (the key, zero-padded, as the first block). Keystream block i (64
bytes) = BLAKE2b-512(key = stream key, nonce (1 byte) || LE64(i)), nonce 0 for the container, 1 for the sealed
header. Outer tag on the sealed header = BLAKE2b-128(key = sealed tag key; the sealed header as both layers
encrypted it, as in the file). Outer tag = BLAKE2b-128(key = tag key; clear header || the container as in the file
|| the sealed header as in the file). SHA3-256(pk_McEliece) is only a label binding the key (a slot stores it,
because a McEliece private key doesn't hold its 1.36 MB public key).

ss_X25519 is X25519(ephemeral private key, the recipient's X25519 key) on the sender's side and X25519(the
recipient's private key, the ephemeral public key) on the recipient's. The X25519 public keys go into the outer
combiner raw, as X-Wing does: a Diffie-Hellman shared secret alone isn't bound to the exchange.

The two keystreams are XORed into the same bytes with independent keys, so the result is at least as hard to
predict as the harder of the two; reading the contents needs both layers' keys, so all four KEMs broken. Each layer
runs in a process of its own (src/rlayer.c), which holds that layer's keys and no others.

**Sealed header's tags:** checked, outer then inner, before anything in the sealed header is read. Both stream
ciphers are malleable: without the tags, a changed byte of the sealed header would reach the parser, and which error
came back would tell whoever changed it something about the plaintext (a name's length, each of its bytes, by
guessing and watching the zero-padding check). With them, any change gives the same error, and the key is kept.

**Tags in this order:** each layer's container tag covers clear header || its container || its sealed header,
which isn't the order of the file: the sender can sign only once the container is encrypted, so each layer tags in
that order in the one pass, and the sealed header goes into its gap last.

**Receiving, in order:** (1) the header's magic, bundle ID, key number and n, and the file's size; (2) the private
bundle with that ID (a drop key past its days + grace is destroyed and the package refused); (3) each layer's two
decapsulations and keys, in its own process; (4) the sealed header's outer, then inner tag; (5) the sealed header:
its kind and label valid, and, for a bundle made for one person, the sender's v2 fingerprint equal to the bundle's
"for" fingerprint, or the package is refused before the container is read (no error names what the sealed header
says until the signature checks out); (6) pass 1: one read of the container, computing both tags and D; both tags,
then the composite signature against the keys in the sealed header; nothing decrypted yet; (7) pass 2: decrypt
into part files, recomputing both tags and D; the outputs go in place only if both tags check again and D equals
pass 1's. Then a paired key's slot is destroyed (zeroed, then its state byte set).

**Size:** n - 32 bytes under one ChaCha20 stream (the inner layer's) keep n at most 256 GiB for every package,
drops included. The outer keystream's 64-bit block counter has no such limit.

### Signatures and text

**Remote signature** (`FILE.pnp-rsig`, 30,038 bytes; also the block inside a signed message):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRG002` |
| 8 | 1 | kind: 1 a file, 2 a message |
| 9 | 4 | made (days) |
| 13 | 1 + 64 | the signer's label (zero-padded) |
| 78 | 64 | the signer's SLH-DSA public key |
| 142 | 32 | the signer's Ed25519 public key |
| 174 | 8 | the signed content's length |
| 182 | 29,856 | composite signature, "PNP Remote signature v2", of *m* = bytes 0-181 \|\| D(content) (the content's two digests, 128 bytes) |

**Text forms:** as v1's (below), with the algorithm line `PNP Remote v2, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s
+ Ed25519)`, the v2 fingerprint, and a `Words:` line (the fingerprint in words) right after the `Fingerprint:` line.
Reading tells the version from the decoded block's length and magic, rebuilds every readable line, the words
included, and refuses the text unless they match exactly.

```
-----BEGIN PNP PUBLIC IDENTITY-----
Identity: PNP Remote v2, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + Ed25519)
Name: LABEL
Fingerprint: 32 groups of 4 hex digits
Words: 40 words
Made: YYYY-MM-DD
(an empty line)
the 173-byte public identity in base64, 64 characters a line
-----END PNP PUBLIC IDENTITY-----
```

**Drop notice** (`DROP.pnp-drop.notice`): a signed message by the drop bundle's owner, whose message is exactly:

```
PNP drop notice
Owner: LABEL
Fingerprint: the owner's fingerprint (32 groups of 4 hex digits)
Drop bundle: the bundle ID (32 hex digits)
SHA3-256: of the public drop bundle file (64 hex digits)
Keys: N, D day(s) each, FIRST to LAST
Retired early: none, or key numbers from 1 and ranges, ascending, comma-separated ("3, 5-7")
```

"Retired early" lists the keys destroyed while a sender could still pick them (their last day not yet passed).
`--to` reads it (beside the bundle, or `--notice`), checks the signature with the bundle's owner keys, takes the
retired keys from its last line, rebuilds the whole message from the bundle it was given and those keys, and
refuses the bundle unless the two are identical; then refuses today's key if it is retired. The signature's date
is the notice's date.

## Remote v1, retired

Written and read by pnp 0.1.1-alpha.0 to 0.1.1-alpha.12 (each file from the version that brought it). Since
0.1.1-alpha.13 every file below is refused by its magic, with a message naming the last version that reads it, and
v1's text forms by their algorithm line. The layouts are kept as they were.


**Identity, public** (`NAME.pnp-id.pub`, 141 bytes):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPIK001` |
| 8 | 4 | created (days) |
| 12 | 1 | label length |
| 13 | 64 | label |
| 77 | 64 | SLH-DSA-SHAKE-256s public key (PK.seed, PK.root) |

**Identity, private** (`NAME.pnp-id`, 0600): `PNPIS001` and the same fields with the 128-byte private key (SK.seed,
SK.prf, PK.seed, PK.root) in place of the public one: 205 bytes. Locked with a passphrase: `PNPIP001`, the 52-byte
protection block of [Protected keys](format.md#protected-keys), then everything after the magic under ChaCha20 (the
protection key, nonce 0): 257 bytes.

**Fingerprint:** SHAKE256("PNP identity v1" || public key), 32 bytes.

**Key bundle, public** (`*.pnp-bundle`): a 200-byte header, then N key sets of 1,380,912 bytes, then the owner's
signature.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRB001` |
| 8 | 16 | bundle ID (random) |
| 24 | 4 | created (days) |
| 28 | 4 | expires (days; 0: never) |
| 32 | 4 | N, the number of keys (1-1000) |
| 36 | 64 | the owner's public key |
| 100 | 1 + 64 | the owner's label (length, then label) |
| 165 | 32 | the fingerprint of the identity it's for |
| 197 | 3 | reserved (0) |
| 200 | N x 1,380,912 | key sets: Classic McEliece 8192128 public key (1,357,824), FrodoKEM-1344-SHAKE (21,520), ML-KEM-1024 (1,568) |
| end - 29,792 | 29,792 | SLH-DSA signature, context "PNP Remote bundle v1", of SHA3-512 of everything before it |

**Key bundle, private** (`*.pnp-bundle.key`, 0600):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRS001` (`PNPRP001`: locked) |
| 8 | 16 | bundle ID |
| 24 | 4 | N |
| 28 | 4 | expires (days; 0: never) |
| 32 | 32 | the fingerprint of the identity it's for (whose signatures packages must carry) |
| 64 | 52 | locked only: the protection block |
| then | N | state bytes: 0 unused, 1 used (its slot is zeros) |
| then | N x 64,056 | slots |

A slot is SHA3-256 of each of the key set's three public keys (96 bytes), then the Classic McEliece private key
(17,704), the FrodoKEM private key (43,088) and the ML-KEM decapsulation key (3,168). Locked, slot i (from 0) is
under ChaCha20 with the protection key and nonce LE32(i + 1). The Classic McEliece private key is pnp's own layout:
delta (32), c (8, 0xFFFFFFFF), the Goppa polynomial's 128 coefficients (2 bytes each), the support alpha_1..alpha_n
(8,192 x 2 bytes), s (1,024). The specification stores Benes control bits where pnp stores the support.

**Remote package** (`FILE.pnp`):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRC001` |
| 8 | 16 | bundle ID |
| 24 | 4 | key number (from 0) |
| 28 | 208 | Classic McEliece ciphertext |
| 236 | 21,696 | FrodoKEM ciphertext |
| 21,932 | 1,568 | ML-KEM ciphertext |
| 23,500 | 8 | n, the container size (a power of two from 1 MiB unless chosen with `--size`; at most 256 GiB) |
| 23,508 | n - 16 | ChaCha20 of: the file's length (8), the file, zeros |
| 23,492 + n | 16 | the tag, XORed with the tag pad |
| 23,508 + n | 29,792 | SLH-DSA signature, context "PNP Remote package v1", of SHA3-512 of everything before it |

**Remote package with several files** (`PNPRC002`): the same layout, with `PNPRC002` as its magic (so it goes into
the key combiner and the signature too). The container's contents, after their length field, are a list of the
files followed by the files one after another:

| Offset (in the contents) | Length | Field |
| --- | --- | --- |
| 0 | 4 | the number of files (2-1000) |
| 4 | 1 | the first file's name length (1-255) |
| 5 | that | its name (UTF-8 as given; no `/` or NUL, never `.` or `..`) |
| then | 8 | its size |
| ... | | the same for each further file, all names different |
| then | the sizes | the files' bytes, in list order |

The contents' length must equal the list's length plus every size. Decrypting writes the files into a new folder.

Keys: (ChaCha20 key 32 || MAC key 32 || tag pad 16) = SHAKE256("PNP Remote v1" || ss_McEliece || ss_FrodoKEM ||
ss_ML-KEM || header (bytes 0 to 23,507) || SHA3-256 of the three public keys). The MAC key's two halves have their top
bits cleared, as for a Native MAC key. ChaCha20 runs with nonce 0 from block 0 (each key encrypts one package). The
tag is pnp's MAC over the header and the encrypted bytes (23,508 + n - 16 bytes from the start).

**Drop bundle, public** (`*.pnp-drop`): a 200-byte header, then N key sets as in a key bundle, then the owner's
signature. Key i (from 0) is for days start + i x D to start + (i + 1) x D - 1.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRD001` |
| 8 | 16 | bundle ID (random) |
| 24 | 4 | created (days) |
| 28 | 4 | start: key 0's first day (days) |
| 32 | 4 | D, each key's days (1-366) |
| 36 | 4 | N, the number of keys (1-1000) |
| 40 | 64 | the owner's public key |
| 104 | 1 + 64 | the owner's label (length, then label) |
| 169 | 4 | grace: the days each key's private half is kept after its days end (0-365) |
| 173 | 27 | reserved (0) |
| 200 | N x 1,380,912 | key sets |
| end - 29,792 | 29,792 | SLH-DSA signature, context "PNP Remote drop bundle v1", of SHA3-512 of everything before it |

**Drop bundle, private** (`*.pnp-drop.key`, 0600): as a private key bundle, with its own header.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRK001` (`PNPRL001`: locked) |
| 8 | 16 | bundle ID |
| 24 | 4 | N |
| 28 | 4 | start (days) |
| 32 | 4 | D |
| 36 | 4 | grace (days) |
| 40 | 24 | reserved (0) |
| 64 | 52 | locked only: the protection block |
| then | N | state bytes: 0 live, 1 destroyed (its slot is zeros) |
| then | N x 64,056 | slots, as in a private key bundle |

A key is destroyed (slot zeroed, then its state byte set, each synced) at the first run after its last day + grace,
or with `--retire-drop`; decrypting never destroys one.

**Drop package** (`FILE.pnp`; `PNPRA001`, or `PNPRA002` with several files): the remote package's header (bytes
0 to 23,507, with this magic) and key combiner; n at most 128 GiB. After the header:

| Offset | Length | Field |
| --- | --- | --- |
| 23,508 | n - 16 | ChaCha20 of: the contents' length (8), the contents, zeros |
| 23,492 + n | 29,792 | the sender's SLH-DSA signature, under the same ChaCha20 stream (continuing) |
| 53,284 + n | 16 | the tag over the header and everything encrypted (23,508 + n - 16 + 29,792 bytes), XORed with the tag pad |

The contents start with the sender block, then the reply bundle, then the file (`PNPRA001`) or the list of files and
the files (`PNPRA002`, as in a remote package with several files):

| Offset (in the contents) | Length | Field |
| --- | --- | --- |
| 0 | 64 | the sender's public key |
| 64 | 1 + 64 | the sender's label (length, then label) |
| 129 | 8 | R, the reply bundle's length (0: none) |
| 137 | R | a public key bundle, made by the sender for the drop's owner |

The signature has the context "PNP Remote drop package v1" and signs SHA3-512 of the header followed by the n - 16
decrypted bytes (length field, contents and zeros). The decrypting side checks the tag first, then the signature
against the public key in the sender block.

**Remote signature** (`FILE.pnp-rsig`, 29,942 bytes; also the block inside a signed message):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRG001` |
| 8 | 1 | kind: 1 a file, 2 a message |
| 9 | 4 | made (days) |
| 13 | 1 + 64 | the signer's label (length, then label, zero-padded) |
| 78 | 64 | the signer's public key |
| 142 | 8 | the signed content's length |
| 150 | 29,792 | SLH-DSA signature, context "PNP Remote signature v1", of bytes 0-149 followed by SHA3-512 of the content |

For a message, the content is its canonical form: the text split at LF, each line's trailing spaces, tabs and CRs
removed, trailing empty lines dropped, joined with LF, no final LF; at most 1 MiB, no NUL bytes.

**Signed message** (text, UTF-8, lines ending in LF; CRLF and trailing blanks are accepted when reading):

```
-----BEGIN PNP SIGNED MESSAGE-----
the canonical message, each line starting with "-" written with "- " before it
-----BEGIN PNP SIGNATURE-----
Signature: PNP Remote, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s)
Signer: LABEL
Fingerprint: 16 groups of 4 hex digits
Date: YYYY-MM-DD
(an empty line)
the 29,942-byte block in base64 (RFC 4648, with padding), 64 characters a line
-----END PNP SIGNATURE-----
```

**Public identity as text:**

```
-----BEGIN PNP PUBLIC IDENTITY-----
Identity: PNP Remote, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s)
Name: LABEL
Fingerprint: 16 groups of 4 hex digits
Made: YYYY-MM-DD
(an empty line)
the 141-byte public identity file in base64, 64 characters a line
-----END PNP PUBLIC IDENTITY-----
```

In both, LABEL has control characters (C0, DEL, C1) shown as `?` and no trailing blanks, and a date outside
0000-9999 is `?`. Reading rebuilds the readable lines from the block and refuses the text unless they match
exactly; the base64 must decode to exactly the block's length, with canonical padding. Text before the first
marker line and after the last is ignored.


## Magics

Every `...001` magic, and `PNPIU002`, is retired: refused with the reason since 0.1.1-alpha.13.

| Magic | File | v | Status |
| --- | --- | --- | --- |
| `PNPIK001` / `PNPIK002` | public identity | 1 / 2 | v1 retired / written, read |
| `PNPIS001` / `PNPIS002` | private identity | 1 / 2 | v1 retired / written, read |
| `PNPIP001` / `PNPIP002` | private identity, locked | 1 / 2 | v1 retired / written, read |
| `PNPIU002` | identity upgrade statement | 2 | retired with v1 |
| `PNPRB001` / `PNPRB002` | key bundle, public | 1 / 2 | v1 retired / written, read |
| `PNPRS001` / `PNPRS002` | key bundle, private | 1 / 2 | v1 retired / written, read |
| `PNPRP001` / `PNPRP002` | key bundle, private, locked | 1 / 2 | v1 retired / written, read |
| `PNPRD001` / `PNPRD002` | drop bundle, public | 1 / 2 | v1 retired / written, read |
| `PNPRK001` / `PNPRK002` | drop bundle, private | 1 / 2 | v1 retired / written, read |
| `PNPRL001` / `PNPRL002` | drop bundle, private, locked | 1 / 2 | v1 retired / written, read |
| `PNPRC001` | package, one file | 1 | retired |
| `PNPRC002` | package, several files | 1 | retired |
| `PNPRA001` / `PNPRA002` | drop package, one file / several | 1 | retired |
| `PNPRE002` | package, every kind | 2 | written, read |
| `PNPRG001` / `PNPRG002` | signature block | 1 / 2 | v1 retired / written, read |

## State files

Under `$XDG_STATE_HOME/pnp` (`~/.local/state/pnp`), folders 0700, files 0600:

| Path | What |
| --- | --- |
| `identities/FINGERPRINT.pnp-id.pub` | the identities you trust (`--trust`), each its public identity file, named by its own fingerprint in hex (128 digits). An identity trusted before 0.1.1-alpha.14 is named by the 32-byte fingerprint of then, which is today's first half; pnp still finds it there, and takes it only if the whole fingerprint matches. A v1 identity trusted before 0.1.1-alpha.13 may still be there; it no longer matches anything (pnp can't read it), and can be deleted. |
| `remote/BUNDLEID` | the sender's record of a bundle made for them: one byte per key, 1 once used (set and synced before a package is written) |
| `drops` | the private drop bundles made here, one absolute path per line: their keys are destroyed when their time is over, at every run |

## Suite names

| Version | Suite |
| --- | --- |
| v1 (retired) | `PNP-R256/Q128 (PNP-REMOTE-v1_MCE8192128-FRODO1344-MLKEM1024_SHAKE256_CHACHA20-WC127_SLHDSA-SHAKE-256s)` |
| v2 | `PNP-R256/Q128 (PNP-REMOTE-v2_MCE8192128-FRODO1344-MLKEM1024-X25519_SHAKE256_CHACHA20-WC127_SLHDSA-SHAKE-256s+ED25519)` |
