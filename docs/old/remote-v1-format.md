> [!IMPORTANT]
> **Retired in pnp 0.1.1-alpha.13 (2026-11-30). Replaced by [Remote v2](remote-v2-format.md), itself retired in
> 0.1.1-alpha.17 and replaced by [Remote v3](../remote-format.md#remote-v3) in [remote-format.md](../remote-format.md).** pnp 0.1.1-alpha.13 and later neither write nor read any file described
> here: each is refused by its magic, with a message naming the last version that reads it (0.1.1-alpha.12). This
> document is kept as a record of Remote's development: what v1 was, and, with [remote.md](../remote.md) ("Remote v1,
> retired"), why it was replaced. Some of v2's layouts are still described from v1's (the private-key layouts of the
> post-quantum KEMs, text forms, the list of files in a package), so remote-format.md links here for those.

# PNP Remote v1 file formats (retired)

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
protection block of [Protected keys](../format.md#protected-keys), then everything after the magic under ChaCha20 (the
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

## Identity upgrade statement (v2, retired with v1)

The one v2 file that existed only to carry a v1 identity's trust over to v2. It was retired with v1, and since
then a v1 identity is replaced by a new v2 one, whose fingerprint is checked as for any new identity.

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
