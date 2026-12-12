# PNP Remote file formats

The files of [remote.md](remote.md): computationally secure only, each with its own magic so that none is ever
taken for a Native file, and none of one version for another. Numbers are little-endian; days are
counted from 1970-01-01 (UTC). Labels are UTF-8, 1-64 bytes, zero-padded, with no NUL inside; pnp makes them
without control characters (C0, DEL, C1) and shows any it reads with those as `?`.

- [Remote v3](#remote-v3) (`PNP...003`, since 0.1.1-alpha.17, the only version read): six key encapsulations in
  two layers, three-part composite signatures, the sender sealed inside every package. HQC-256 joined the inner
  layer in 0.1.2-alpha.0, which changed the layouts of key sets, slots and packages in place
  ([before HQC](#remote-v3-before-hqc)).
- [Remote v2, retired](#remote-v2-retired) (`PNP...002`): written and read from 0.1.1-alpha.11 to 0.1.1-alpha.16;
  layouts in [old/remote-v2-format.md](old/remote-v2-format.md).
- [Remote v1, retired](#remote-v1-retired) (`PNP...001`): written and read up to 0.1.1-alpha.12; layouts in
  [old/remote-v1-format.md](old/remote-v1-format.md), which v3 still points to for the KEMs' private-key layouts,
  text forms and the list of files in a package.
- [Magics](#magics), [state files](#state-files) and [suite names](#suite-names), for all three.

## Remote v3

### Primitives and hashes

| Name | Definition |
| --- | --- |
| SHA3-256, SHA3-512, SHAKE256 | FIPS 202 |
| SHA-512, SHA-384 | FIPS 180-4 (src/sha512.c); SHA-384 only inside ECDSA P-384 and RFC 6979's HMAC-SHA-384 |
| BLAKE2b | RFC 7693, keyed as its section 2.5 says |
| SLH-DSA | SLH-DSA-SHAKE-256s, FIPS 205, pure signing with a context string, hedged |
| ML-DSA | ML-DSA-87, FIPS 204, pure signing (not HashML-DSA) with a context string, hedged (32 fresh bytes per signature); the private key stored as its 32-byte seed ξ |
| ECDSA P-384 | FIPS 186-5, curve P-384, SHA-384. The nonce k by RFC 6979 with the additional data of its section 3.6: 48 fresh bytes per signature (with none, it is plain RFC 6979, which is how it is tested against the RFC's examples). Signature r \|\| s, 48 bytes each, big-endian. Signers write only low s (s <= n/2); verifiers refuse high s, r or s of 0, and r or s >= n, so each signature has one encoding |
| ECDH P-384 | NIST SP 800-56A: the shared secret is the x-coordinate of sk x Q (48 bytes); a result at infinity is refused (it can't happen for a valid Q and a scalar in [1, n-1]: a guard against a bug). Valid points with x = 0 are accepted |
| P-384 points | SEC 1 compressed: 0x02 or 0x03 (y's parity) \|\| x, 49 bytes, x big-endian. Refused: any other first byte, x >= p (one key would otherwise have two encodings, so two fingerprints), and an x with no y on the curve. **Every** P-384 key read goes through this: identities (public, and private after the key is recomputed), a bundle's owner, every key set's ECDH key, the sealed header's sender, a signature's signer and a package's ephemeral key. Private scalars: 48 fresh bytes, drawn again while 0 or >= n |
| sntrup1277 | Streamlined NTRU Prime, round-3 specification (2020-10-07), kem/sntrup1277: p = 1,277, q = 7,879, w = 492. Hash is the first 32 bytes of SHA-512, with a prefix byte per use; implicit rejection. Private key in the specification's encoding: f (320), 1/g (320), the public key (2,067), ρ (320), Hash_4 of the public key (32). Sampling as the reference code does (OpenSSH's sntrup761.c), so outputs match byte for byte from the same random bytes. pnp's own rule: a public key is accepted only if decoding and re-encoding it gives back the same 2,067 bytes |
| HQC-256 | HQC-5 of the HQC team's specification of 2026-10-12 and their reference implementation v5.1.0 (FIPS 207 isn't published yet): n = 57,637, omega = 132, omega_r = omega_e = 150, salted FO transform with implicit rejection. Public key seed_ek (32) \|\| s (7,205); private key seed_KEM (32), the specification's default form, from which decapsulation rebuilds the key pair; ciphertext u (7,205) \|\| v (7,200) \|\| salt (16); shared secret 32. seed_PKE \|\| sigma = SHAKE256(seed_KEM \|\| 0x20) as the reference implementation computes it (the specification's text has no 0x20). pnp's own rule: a public key is accepted only if s's 3 padding bits (the top 3 of its last byte) are zero |
| Classic McEliece, FrodoKEM, ML-KEM | Classic McEliece 8192128, FrodoKEM-1344-SHAKE, ML-KEM-1024, with v1's private-key layouts ([old/remote-v1-format.md](old/remote-v1-format.md)) |
| ChaCha20 | RFC 8439, a 32-byte key and a 12-byte nonce: nonce *k* is LE32(*k*) followed by eight zero bytes |
| MAC | pnp's Wegman-Carter MAC mod 2^127 - 1 ([format.md](format.md#the-integrity-check)), the key's halves with their top bits cleared |

Every random byte (the KEMs' seeds and coins, sntrup1277's polynomials, the ECDH scalars, every signature's hedge)
comes straight from pnp's sources (src/rng.c: getrandom XORed with the health-tested hardware sources). pnp hashes
nothing on that path, so no random byte passes through its Keccak code.

### Composite signatures

Every v3 signature, for a context string *ctx*, a message *m* and the signer's identity (whose three public keys
every verifier holds):

```
F      = the signer's fingerprint (below), recomputed by the verifier            64 bytes
P      = "PNP composite v3 (ECDSA-P384 + ML-DSA-87 + SLH-DSA-SHAKE-256s)"       the profile
L_E    = P || ": ECDSA-P384",  L_M = P || ": ML-DSA-87",  L_S = P || ": SLH-DSA-SHAKE-256s"
D      = SHA3-512(m) || SHA-512(m)                                               128 bytes
X_i(d) = LEN8(L_i) || L_i || LEN8(ctx) || ctx || F || d
E = ECDSA-P384.sign(sk_E, X_E(D))                    (SHA-384 inside)             96 bytes
M = ML-DSA-87.sign(sk_M, X_M(D), context = ctx)                                4,627 bytes
S = SLH-DSA.sign(sk_S, X_S(SHA3-512(m)), context = ctx)                       29,792 bytes
signature = E || M || S                                                       34,515 bytes
```

A verifier checks all three and accepts only if all three verify: there is no partial acceptance, and one message
for any failure. Each part has its own label, so no part's input reads as another's or as any other pnp input; every
part signs F, so the composite itself binds all three public keys. A key of a pnp identity is used in this profile
only: never alone, never in another composite. ECDSA and ML-DSA sign both digests, so forging either through D needs
a collision in SHA3-512 **and** SHA-512; ECDSA is hash-then-sign, so its part can also be moved by a SHA-384
collision (about 2^192 classical work), which the other two parts don't use. SLH-DSA is SHAKE256 throughout and signs
the SHA3-512 digest. That the composite is unforgeable while any one part is, is a design goal: the composition has
no written proof yet.

F covers the three public keys, not the label or the created day: the same keys under another name verify. The
contexts are "PNP Remote bundle v3", "PNP Remote drop bundle v3", "PNP Remote package v3" and "PNP Remote signature
v3"; no v1 or v2 context ends in "v3".

### Identities

**Identity, public** (`NAME.pnp-id.pub`, 2,782 bytes):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPIK003` |
| 8 | 4 | created (days) |
| 12 | 1 | label length (1-64) |
| 13 | 64 | label |
| 77 | 64 | SLH-DSA public key (PK.seed, PK.root) |
| 141 | 49 | ECDSA P-384 public key (compressed) |
| 190 | 2,592 | ML-DSA-87 public key |

**Identity, private** (`NAME.pnp-id`, 0600, 285 bytes): `PNPIS003`, created, label length and label as above, the
128-byte SLH-DSA private key (SK.seed, SK.prf, PK.seed, PK.root) at 77, the 48-byte P-384 scalar (in [1, n-1]) at
205 and the 32-byte ML-DSA seed ξ at 253. The public keys are recomputed when it is read. Locked: `PNPIP003`, the
52-byte protection block ([format.md](format.md#protected-keys)), then everything after the magic under ChaCha20
(the protection key, nonce 0): 337 bytes. The three key pairs are independent, each from its own random bytes.

**Fingerprint:** 64 bytes from two hash families side by side, with I = "PNP identity v3" || SLH-DSA public key ||
P-384 public key (49) || ML-DSA public key:

```
fingerprint = SHAKE256(I, 32 bytes) || the first 32 bytes of SHA-512(I)
```

Shown as 32 groups of 4 hex digits. A second identity with someone's fingerprint has to match both halves: a second
preimage in SHAKE256 **and** in SHA-512 truncated to 256 bits. With one hash broken outright, the other half still
stands at 256 bits (about 2^128 against a quantum attacker).

**In words:** the same 64 bytes as a big-endian number in base 7776, most significant digit first, exactly 40 digits
(leading zeros kept); digit *d* is line *d*, from 0, of the EFF large word list (`data/eff_large_wordlist.txt`:
`abacus` is 0, `zoom` 7775). 7776^40 > 2^512, so all 512 bits are kept. Reading: 128 hex digits (spaces allowed), or
exactly 40 words separated by any whitespace, any case, each in the list, the value below 2^512.

### Key sets, bundles and drop bundles

**Key set:** Classic McEliece 8192128 public key (1,357,824), FrodoKEM-1344-SHAKE (21,520), ML-KEM-1024 (1,568),
HQC-256 (7,237), sntrup1277 (2,067), ECDH P-384 (49, compressed): 1,390,265 bytes.

**Slot:** SHA3-256 of each of the first four public keys (128), the Classic McEliece private key (17,704), FrodoKEM
(43,088), ML-KEM (3,168), HQC (32, seed_KEM), sntrup1277 (3,059, which holds its own public key), the ECDH P-384
scalar (48): 67,227 bytes. The P-384 public key isn't stored; it is the scalar times the base point. HQC's public key
isn't either: it is rebuilt from seed_KEM, and its hash is here for the combiner.

**Key bundle, public** (`*.pnp-bundle`):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRB003` |
| 8 | 16 | bundle ID (random) |
| 24 | 4 | created (days) |
| 28 | 4 | expires (days; 0: never) |
| 32 | 4 | N, the number of keys (1-1000) |
| 36 | 64 | the owner's SLH-DSA public key |
| 100 | 49 | the owner's ECDSA P-384 public key |
| 149 | 2,592 | the owner's ML-DSA public key |
| 2,741 | 1 + 64 | the owner's label (length, then label) |
| 2,806 | 64 | the fingerprint of the identity it's for |
| 2,870 | 10 | reserved (0) |
| 2,880 | N x 1,390,265 | key sets |
| end - 34,515 | 34,515 | composite signature, "PNP Remote bundle v3", of everything before it |

**Drop bundle, public** (`*.pnp-drop`): key *i* (from 0) is for days start + *i* x D to start + (*i* + 1) x D - 1.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRD003` |
| 8 | 16 | bundle ID (random) |
| 24 | 4 | created (days) |
| 28 | 4 | start: key 0's first day (days) |
| 32 | 4 | D, each key's days (1-366) |
| 36 | 4 | N (1-1000) |
| 40 | 64 | the owner's SLH-DSA public key |
| 104 | 49 | the owner's ECDSA P-384 public key |
| 153 | 2,592 | the owner's ML-DSA public key |
| 2,745 | 1 + 64 | the owner's label |
| 2,810 | 4 | grace: days each key's private half is kept after its days end (0-365) |
| 2,814 | 66 | reserved (0) |
| 2,880 | N x 1,390,265 | key sets |
| end - 34,515 | 34,515 | composite signature, "PNP Remote drop bundle v3", of everything before it |

**Key bundle, private** (`*.pnp-bundle.key`, 0600):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRS003` (`PNPRP003`: locked) |
| 8 | 16 | bundle ID |
| 24 | 4 | N |
| 28 | 4 | expires (days; 0: never) |
| 32 | 64 | the fingerprint of the identity it's for (whose signatures packages must carry) |
| 96 | 52 | locked only: the protection block |
| then | N | state bytes: 0 unused, 1 used (its slot is zeros) |
| then | N x 67,227 | slots |

**Drop bundle, private** (`*.pnp-drop.key`, 0600): `PNPRK003` (locked `PNPRL003`), bundle ID (16), N (4), start
(4), D (4), grace (4), zeros to 96 bytes; then as above (protection block when locked, N state bytes: 0 live, 1
destroyed; slots). Locked, slot *i* (from 0) is under ChaCha20 with the protection key and nonce LE32(*i* + 1).

**Reading a bundle:** the magic picks the kind; N, D, grace and the label within their ranges; the owner's P-384 key
a valid point; the file exactly 2,880 + N x 1,390,265 + 34,515 bytes; the composite signature; then every key set's
HQC key with its padding bits zero, its sntrup1277 key in its one encoding and its P-384 key a valid point. Any
failure refuses the whole bundle.

### Packages

One layout and one magic, `PNPRE003`, for packages sent with a bundle made for one person and for drop packages: an
observer sees a header, a container and tags of the same size either way. Every package is in **two layers**, one
inside the other, each with its own keys, cipher and tags ([remote.md](remote.md), "Two layers").

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRE003` |
| 8 | 16 | bundle ID |
| 24 | 4 | key number (from 0) |
| 28 | 208 | Classic McEliece ciphertext |
| 236 | 21,696 | FrodoKEM ciphertext |
| 21,932 | 1,568 | ML-KEM ciphertext |
| 23,500 | 14,421 | HQC ciphertext |
| 37,921 | 1,847 | sntrup1277 ciphertext |
| 39,768 | 49 | ECDH P-384 ephemeral public key (compressed; new for each package) |
| 39,817 | 8 | n, the container size (a power of two from 1 MiB, or `--size`; at most 256 GiB) |
| 39,825 | 37,286 | the sealed signature header, encrypted by the inner layer, then the outer (each its stream's nonce 1) |
| 77,111 | 16 | the inner layer's tag on the sealed header |
| 77,127 | 16 | the outer layer's tag on the sealed header |
| 77,143 | n - 32 | the container: the contents' length (8), the contents, zeros; encrypted by the inner layer, then the outer (nonce 0) |
| 77,111 + n | 16 | the inner layer's tag |
| 77,127 + n | 16 | the outer layer's tag |

The package is n + 77,143 bytes. Bytes 0-39,824 are the clear header.

**Sealed signature header** (37,286 bytes before encryption):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 1 | kind: 1 one file, 2 several files |
| 1 | 64 | the sender's SLH-DSA public key |
| 65 | 49 | the sender's ECDSA P-384 public key |
| 114 | 2,592 | the sender's ML-DSA public key |
| 2,706 | 1 + 64 | the sender's label (length, then label, zero-padded) |
| 2,771 | 34,515 | composite signature, "PNP Remote package v3", of *m* below |

*m* = clear header (39,825 bytes) || sealed header bytes 0-2,770 as they are before encryption || the container
(n - 32 bytes) **as it is in the file** (both layers' encryption).

**Contents** (inside the container, after its 8-byte length field; the length is at most n - 40):

| Offset (in the contents) | Length | Field |
| --- | --- | --- |
| 0 | 8 | R, the reply bundle's length (0: none; otherwise a whole v3 public bundle, at most 1,000 keys) |
| 8 | R | a public key bundle made by the sender for the recipient |
| 8 + R | | kind 1: the file; kind 2: the list of files and the files, as in a v1 package with several files ([old/remote-v1-format.md](old/remote-v1-format.md)) |

What both combiners bind of the recipient's key set, B (2,244 bytes) = SHA3-256(pk_McEliece) || SHA3-256(pk_FrodoKEM)
|| SHA3-256(pk_ML-KEM) || SHA3-256(pk_HQC) (the slot's first 128 bytes) || pk_sntrup1277 || pk_P384.

**The inner layer** (FrodoKEM, ML-KEM and HQC; SHA-3, ChaCha20 and pnp's one-time MAC):

```
ChaCha20 key (32) || MAC key (32) || tag pad (16) || sealed MAC key (32) || sealed tag pad (16) = SHAKE256_128(
    "PNP Remote v3 inner" || ss_FrodoKEM || ss_ML-KEM || ss_HQC (32 bytes each)
    || clear header (bytes 0-39,824: every ciphertext, the ephemeral P-384 key, n)
    || SHA3-256(pk_FrodoKEM) || SHA3-256(pk_ML-KEM) || SHA3-256(pk_HQC))
```

Each MAC key's halves have their top bits cleared (a key with a half equal to 2^127 - 1 is refused, chance 2^-125 in
all). ChaCha20 (RFC 8439, 32-bit block counter from 0): nonce 0 for the container, nonce 1 for the sealed header.
Inner tag on the sealed header = MAC(sealed MAC key; the sealed header as the inner layer encrypted it) XOR sealed
tag pad. Inner tag = MAC(MAC key; clear header || the container as the inner layer encrypted it || the sealed header
as the inner layer encrypted it) XOR tag pad.

**The outer layer** (Classic McEliece, sntrup1277 and ECDH P-384; every step of its own is BLAKE2b):

```
prk = BLAKE2b-512("PNP Remote v3 outer" || ss_McEliece (32) || ss_sntrup1277 (32) || ss_P384 (48)
    || clear header (bytes 0-39,824) || SHA3-256(pk_McEliece) || pk_sntrup1277 || pk_P384)
stream key = BLAKE2b-256(key = prk, "stream")
tag key = BLAKE2b-256(key = prk, "tag")
sealed tag key = BLAKE2b-256(key = prk, "sealed tag")
```

Keystream block i (64 bytes) = BLAKE2b-512(key = stream key, nonce (1 byte) || LE64(i)), nonce 0 for the container,
1 for the sealed header. Outer tag on the sealed header = BLAKE2b-128(key = sealed tag key; the sealed header as in
the file). Outer tag = BLAKE2b-128(key = tag key; clear header || the container as in the file || the sealed header
as in the file).

ss_P384 is ECDH(ephemeral scalar, the recipient's key) on the sender's side and ECDH(the recipient's scalar, the
ephemeral key) on the recipient's. The recipient's sntrup1277 and P-384 keys go into the combiner raw, as X-Wing
takes X25519's (docs/research.md): seen as a KEM, Diffie-Hellman isn't ciphertext second-preimage resistant, so its
ciphertext (the ephemeral key, in the clear header) and the recipient's key both have to be hashed in. sntrup1277's
key goes in whole rather than hashed, since hashing it with SHA3-256 would put Keccak on the one path that has none.
SHA3-256(pk_McEliece) is computed by the main process and is only a public label binding the key (a McEliece private
key doesn't hold its 1.36 MB public key). Apart from McEliece itself, which uses SHAKE256 inside, nothing in the outer
layer uses Keccak: sntrup1277 hashes with SHA-512, P-384 with nothing, and the combiner, keystream and tags are
BLAKE2b (src/rlayer_outer.c, which tests/run.sh checks with nm; test builds also stop the outer worker if it calls
Keccak anywhere but inside McEliece).

The two keystreams are XORed into the same bytes with independent keys, so the result is at least as hard to
predict as the harder of the two; reading the contents needs both layers' keys, so all six KEMs broken. Each layer
runs in processes of its own (src/rlayer.c), which hold that layer's keys and no others.

**Sealed header's tags:** checked, outer then inner, before anything in the sealed header is read. Both stream
ciphers are malleable: without the tags, a changed byte of the sealed header would reach the parser, and which error
came back would tell whoever changed it something about the plaintext. With them, any change gives the same error,
and the key is kept.

**Tags in this order:** each layer's container tag covers clear header || its container || its sealed header,
which isn't the order of the file: the sender can sign only once the container is encrypted, so each layer tags in
that order in the one pass, and the sealed header goes into its gap last.

**Receiving, in order:** (1) the header's magic, bundle ID, key number and n, and the file's size; (2) the private
bundle with that ID (a drop key past its days + grace is destroyed and the package refused); (3) each layer's
decapsulations and keys, in its own process (the ephemeral key must be a valid point); (4) the sealed header's
outer, then inner tag; (5) the sealed header: its kind, label and sender's P-384 key valid, and, for a bundle made
for one person, the sender's fingerprint equal to the bundle's "for" fingerprint, or the package is refused before
the container is read (no error names what the sealed header says until the signature checks out); (6) pass 1: one
read of the container, computing both tags and D; both tags, then the composite signature against the keys in the
sealed header; nothing decrypted yet; (7) pass 2: decrypt into part files, recomputing both tags and D; the outputs
go in place only if both tags check again and D equals pass 1's. Then a paired key's slot is destroyed (zeroed and
fsynced, then its state byte set and fsynced). From reading the state byte to setting it, pnp holds an exclusive
flock(2) on the private bundle (shared for `--verify` and drop keys, which aren't destroyed after use), so two runs
can't both find a paired key unused. A slot of zeros under a 0 state byte is a key whose destruction stopped between
the two steps: it is refused as destroyed, and its state byte set.

**Size:** n - 32 bytes under one ChaCha20 stream (the inner layer's) keep n at most 256 GiB for every package,
drops included. The outer keystream's 64-bit block counter has no such limit.

### Signatures and text

**Remote signature** (`FILE.pnp-rsig`, 37,306 bytes; also the block inside a signed message):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | `PNPRG003` |
| 8 | 1 | kind: 1 a file, 2 a message |
| 9 | 4 | made (days) |
| 13 | 1 + 64 | the signer's label (zero-padded) |
| 78 | 64 | the signer's SLH-DSA public key |
| 142 | 49 | the signer's ECDSA P-384 public key |
| 191 | 2,592 | the signer's ML-DSA public key |
| 2,783 | 8 | the signed content's length |
| 2,791 | 34,515 | composite signature, "PNP Remote signature v3", of *m* = bytes 0-2,790 \|\| D(content) (the content's two digests, 128 bytes) |

**Text forms:** as v1's ([old/remote-v1-format.md](old/remote-v1-format.md)), with the algorithm line `PNP Remote
v3, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + ML-DSA-87 + ECDSA-P384)`, the fingerprint, and a `Words:` line (the
fingerprint in words) right after the `Fingerprint:` line. Reading rebuilds every readable line from the decoded
block, the words included, and refuses the text unless they match exactly. A text form whose algorithm line is v1's
or v2's is refused as retired.

```
-----BEGIN PNP PUBLIC IDENTITY-----
Identity: PNP Remote v3, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + ML-DSA-87 + ECDSA-P384)
Name: LABEL
Fingerprint: 32 groups of 4 hex digits
Words: 40 words
Made: YYYY-MM-DD
(an empty line)
the 2,782-byte public identity in base64, 64 characters a line (58 lines)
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

### Remote v3 before HQC

pnp 0.1.1-alpha.17 wrote Remote v3 without HQC-256, under the same magics. 0.1.2-alpha.0 changed the layouts in
place, so those files are told apart only by their sizes, and refused with the reason (only 0.1.1-alpha.17 reads
them). The differences, all from HQC's absence:

- key set: 1,383,028 bytes (no HQC public key between ML-KEM's and sntrup1277's);
- slot: 67,163 bytes (pkh 96 bytes, three hashes; no HQC seed);
- package: n + 62,722 bytes, the clear header 25,404 (no HQC ciphertext: sntrup1277's at 23,500, the ephemeral key at
  25,347, n at 25,396); the inner combiner took ss_FrodoKEM || ss_ML-KEM and the two hashes SHA3-256(pk_FrodoKEM) ||
  SHA3-256(pk_ML-KEM).

Identities, fingerprints, signatures and signed text hold no KEM key and are the same in both.

## Remote v2, retired

Remote v2 (`PNP...002`: Classic McEliece, FrodoKEM, ML-KEM and X25519; Ed25519 + SLH-DSA signatures) was written and
read by pnp 0.1.1-alpha.11 to 0.1.1-alpha.16; since 0.1.1-alpha.17 every v2 file is refused by its magic, and v2's
text forms by their algorithm line, with the reason and the last version that reads them. Its layouts are kept in
[old/remote-v2-format.md](old/remote-v2-format.md).

## Remote v1, retired

Remote v1 (`PNP...001`) was written and read by pnp 0.1.1-alpha.0 to 0.1.1-alpha.12; since 0.1.1-alpha.13 every
v1 file, and the v2 identity upgrade statement (`PNPIU002`) that carried a v1 identity over, is refused by its
magic with the reason. Their layouts are kept in [old/remote-v1-format.md](old/remote-v1-format.md).

## Magics

Every `...001` and `...002` magic is retired: `...001` (and `PNPIU002`) refused with the reason since 0.1.1-alpha.13,
the rest of `...002` since 0.1.1-alpha.17.

| Magic | File | Written, read |
| --- | --- | --- |
| `PNPIK003` | public identity | v3 |
| `PNPIS003` | private identity | v3 |
| `PNPIP003` | private identity, locked | v3 |
| `PNPRB003` | key bundle, public | v3 |
| `PNPRS003` | key bundle, private | v3 |
| `PNPRP003` | key bundle, private, locked | v3 |
| `PNPRD003` | drop bundle, public | v3 |
| `PNPRK003` | drop bundle, private | v3 |
| `PNPRL003` | drop bundle, private, locked | v3 |
| `PNPRE003` | package, every kind | v3 |
| `PNPRG003` | signature block | v3 |
| `PNPIK002`, `PNPIS002`, `PNPIP002`, `PNPRB002`, `PNPRS002`, `PNPRP002`, `PNPRD002`, `PNPRK002`, `PNPRL002`, `PNPRE002`, `PNPRG002` | v2's files, as above | retired (0.1.1-alpha.17) |
| `PNPIU002` | identity upgrade statement (v1 to v2) | retired (0.1.1-alpha.13) |
| `PNPIK001`, `PNPIS001`, `PNPIP001`, `PNPRB001`, `PNPRS001`, `PNPRP001`, `PNPRD001`, `PNPRK001`, `PNPRL001`, `PNPRC001`, `PNPRC002`, `PNPRA001`, `PNPRA002`, `PNPRG001` | v1's files | retired (0.1.1-alpha.13) |

## State files

Under `$XDG_STATE_HOME/pnp` (`~/.local/state/pnp`), folders 0700, files 0600:

| Path | What |
| --- | --- |
| `identities/FINGERPRINT.pnp-id.pub` | the identities you trust (`--trust`), each its public identity file, named by its own fingerprint in hex (128 digits). Identities trusted under v1 or v2 may still be there; pnp no longer reads them, and they can be deleted. |
| `remote/BUNDLEID` | the sender's record of a bundle made for them: one byte per key, 1 once used (set and synced before a package is written) |
| `drops` | the private drop bundles made here, one absolute path per line: their keys are destroyed when their time is over, at every run |

## Suite names

| Version | Suite |
| --- | --- |
| v1 (retired) | `PNP-R256/Q128 (PNP-REMOTE-v1_MCE8192128-FRODO1344-MLKEM1024_SHAKE256_CHACHA20-WC127_SLHDSA-SHAKE-256s)` |
| v2 (retired) | `PNP-R256/Q128 (PNP-REMOTE-v2_MCE8192128-FRODO1344-MLKEM1024-X25519_SHAKE256_CHACHA20-WC127_SLHDSA-SHAKE-256s+ED25519)` |
| v3 (0.1.1-alpha.17, before HQC) | `PNP-R256/Q128 (PNP-REMOTE-v3_INNER-FRODO1344-MLKEM1024_SHAKE256_CHACHA20-WC127_OUTER-MCE8192128-SNTRUP1277-ECDHP384_BLAKE2B_SLHDSA-SHAKE-256s+MLDSA87+ECDSAP384)` |
| v3 | `PNP-R256/Q128 (PNP-REMOTE-v3_INNER-FRODO1344-MLKEM1024-HQC256_SHAKE256_CHACHA20-WC127_OUTER-MCE8192128-SNTRUP1277-ECDHP384_BLAKE2B_SLHDSA-SHAKE-256s+MLDSA87+ECDSAP384)` |
