# pnp file format (versions 003 and 002)

pnp writes two files: the ciphertext (`FILE.pnp`) and the key (`FILE.pnp.key`). With `--shares N`, the key is
written as N share files instead (`FILE.pnp.key.1` … `FILE.pnp.key.N`, see [Key shares](#key-shares)). With
`--protect`, the key or each share is locked with a passphrase (see [Protected keys](#protected-keys)).

pnp writes **format 003** by default and **format 002** with `--format 2`. It decrypts 003, 002 and 001. Numbers are
little-endian.

## Version 003: containers and ranges

The ciphertext is a **container**: a header, then n bytes that look uniformly random. The file sits in one
**range** of them, at a random offset, and every other byte is random noise. The key opens that range.

| Offset | Length | Container (`.pnp`)               | Offset | Length | Key (`.pnp.key`)                 |
|-------:|-------:|----------------------------------|-------:|-------:|----------------------------------|
| 0      | 8      | magic `PNPCT003` (ASCII)         | 0      | 8      | magic `PNPKY003` (ASCII)         |
| 8      | 16     | ID                               | 8      | 16     | the same ID                      |
| 24     | n      | the container's data (below)     | 24     | 8      | offset (LE64), 0 ≤ offset < n    |
|        |        |                                  | 32     | 8      | length len (LE64), len + 16 ≤ n  |
|        |        |                                  | 40     | 16     | MAC key k                        |
|        |        |                                  | 56     | 16     | MAC key s                        |
|        |        |                                  | 72     | 16     | tag pad                          |
|        |        |                                  | 88     | len/n  | pad (short or padded form)       |

- **The data is a circle.** Byte i of the range is data byte (offset + i) mod n, so a range may run past the end
  and carry on from the start. The range is len + 16 bytes: the file XOR the pad, then the MAC tag XOR the tag pad.
  Every data byte outside the range is **noise**, from the same hardware sources as the pad.
- **The size n:** by default the next power of two that holds the file and its tag (len + 16), at least 1 MiB. So a
  container's size tells only which bucket the file falls in: every file of 1 to 1 MiB − 16 bytes gives a 1 MiB
  container, every file up to 2 MiB − 16 a 2 MiB one, and so on. `--size N` chooses n exactly (at least len + 16).
- **The offset** is uniform on 0 … n − 1, from the hardware sources (8 random bytes, redrawn when below
  2^64 mod n so no value is likelier than another).
- **Why noise from the hardware sources:** without a key, every data byte is uniform, range or not. A software
  generator's output can in principle be told apart from true randomness by an attacker with unlimited computing
  power, which would show where the range is; so pnp never fills a container from `getrandom()` alone.
- **The tag is stored encrypted.** A tag is below p = 2^127 − 1, so in clear the top bit of its last byte would
  always be 0, unlike the noise around it. XORed with 16 random bytes, it's uniform too.
- **The MAC** is the [integrity check](#the-integrity-check) below, over M = ID ‖ LE64 offset ‖ LE64 length ‖ the
  file. The range is part of M, so a key changed to point elsewhere fails the check. Noise outside the range isn't
  checked: it isn't part of the file.
- **Key forms.** The **key material** is everything after the key's header: offset, length, k, s, tag pad, pad (the
  first 64 bytes are the **range prefix**). A **short** key (the default, `--key-form short`) has len pad bytes. A
  **padded** key (`--key-form padded`) has n: the pad, then fresh random bytes, so its size is that of a key for
  the whole container and doesn't give the file's length away. Its offset and length are still readable in a plain
  key; they're hidden in shares (each share's material is uniform) and, computationally only, under `--protect`.
  pnp tells the forms apart by length: material of 64 + len bytes is short, 64 + n padded. Nothing else is valid.
- Shares and `--protect` work on the key material exactly as in version 002: magics `PNPSH003`, `PNPKP003`,
  `PNPSP003`, with the same share header and protection block.

Decrypting checks, before writing anything: the IDs match; offset < n and len + 16 ≤ n; the key material is
64 + len or 64 + n bytes (every share alike); then the tag. The output takes its real name only if the tag matches.

**Several ranges in one container** ([hidden.md](hidden.md)). A container may hold more than one range, each opened
by its own key: hidden files (`--hide`), made with the container, and decoy keys (`--decoy`), made later from the
container alone. The format doesn't change: every key, hidden or not, is exactly the key described above, with the
container's ID, and nothing in a key or the container says how many ranges there are.

- Ranges never overlap (round the circle). n comes from the first file alone (or `--size`), and every range must fit:
  the sum of (len + 16) over all ranges ≤ n.
- Placement: each range's offset is uniform on 0 … n − 1, whatever else the container holds. pnp draws the first
  range's offset, a uniform order of the others round the circle, and the free bytes after each range as k gaps
  ≥ 0 summing to the free space (k − 1 distinct uniform "bars" among free + k − 1 places), all from the hardware
  sources.
- The container is written round the circle from the first range: each range (file XOR pad, tag XOR tag pad), then
  noise up to the next.
- Each range's key is protected (`--protect`) with its own salt, so with its own ChaCha20 key: the keystream for a
  share number is the same within one salt, and the same keystream over two key materials would give away their XOR.
- A decoy key for a range holding C then T is pad = C XOR M′, a fresh MAC key, tag pad = T XOR MAC(ID ‖ offset ‖
  len ‖ M′): an ordinary key, decrypted and checked like any other.

## Version 002 (`--format 2`)

The ciphertext is as long as the file plus 40 bytes, so it doesn't hide the file's length. For a file of n bytes:

| Offset | Length | Ciphertext (`.pnp`)              | Offset | Length | Key (`.pnp.key`)                 |
|-------:|-------:|----------------------------------|-------:|-------:|----------------------------------|
| 0      | 8      | magic `PNPCT002` (ASCII)         | 0      | 8      | magic `PNPKY002` (ASCII)         |
| 8      | 16     | ID                               | 8      | 16     | the same ID                      |
| 24     | n      | plaintext XOR pad                | 24     | 16     | MAC key k (little-endian)        |
| 24 + n | 16     | MAC tag (little-endian)          | 40     | 16     | MAC key s (little-endian)        |
|        |        |                                  | 56     | n      | pad                              |

The key material is MAC key k, MAC key s, then the pad (32 + n bytes). The MAC is over M = ID ‖ plaintext, and
the tag is stored in clear (harmless here: nothing is hidden around it).

## Both versions

- **ID:** 16 random bytes made for each encryption, the same in both files. Decrypting refuses a key whose ID
  doesn't match, so a key from another file can't silently produce garbage. The ID isn't secret, and it reveals
  nothing about the contents.
- **Pad:** each byte the XOR of every hardware source in use and the kernel's `getrandom()` (see
  [src/rng.c](../src/rng.c)).
- **MAC key and tag:** the integrity check (see [below](#the-integrity-check)). k and s are fresh random values from
  the same sources as the pad, each below p = 2^127 − 1.
- The trailing `003` or `002` in the magic is the format version. A later version that changes the layout gets a
  new number, and older pnp versions refuse it instead of misreading it.

## The integrity check

A one-time pad hides the contents but doesn't detect changes: flipping a bit in the ciphertext flips the same bit
in the decrypted file. HMAC or a hash would detect changes only *computationally*, which P = NP could break. So pnp
uses a **one-time MAC** (Wegman–Carter), which is information-theoretically secure, like the pad itself.

M is, in version 003, the ID, the range's offset and length (LE64 each) and the file; in version 002, the ID and
the plaintext. Cut M into 8-byte blocks m₁ … m_L, read as little-endian integers, with the last block padded with
zero bytes. Then, with all arithmetic mod p = 2^127 − 1:

```
acc = 0
for each block m:   acc = (acc + m) × k
acc = (acc + len(M)) × k
tag = acc + s
```

That is, tag = m₁k^(L+1) + m₂k^L + … + m_Lk² + len(M)·k + s (mod p).

- **Why a forgery fails, except with a tiny probability:** s is used once, so the tag tells an attacker nothing about k. For any change to the
  ciphertext (or to the key's pad), the difference between the true and the changed tag is a nonzero polynomial in
  k of degree at most L + 1, so a change goes unnoticed with probability at most (L + 1) / p. That's about 2^-90 for
  a 1 TiB file, whatever computing power the attacker has.
- **What it covers:** the decrypted plaintext (and in version 003 the range's position). So it catches a changed
  or damaged ciphertext, a damaged tag, and also a damaged key or share (a wrong pad gives the wrong plaintext, a
  wrong k or s the wrong tag, a wrong offset or length the wrong M). A container's noise isn't covered: it isn't
  part of the file, and changing it changes nothing that's decrypted.
- **When it's checked:** pnp decrypts into a hidden temporary file and renames it into place only if the tag
  matches. If it doesn't, nothing is written.

## Key shares

With `--shares N` (2 to 16), there is no single key file. Each share has a 26-byte header, then a body as long as
the key material (version 003: 64 + len or 64 + n bytes; version 002: 32 + n):

| Offset | Length | Share (`.pnp.key.1` … `.pnp.key.N`)                  |
|-------:|-------:|------------------------------------------------------|
| 0      | 8      | magic `PNPSH003` (`PNPSH002` in version 002)         |
| 8      | 16     | the ciphertext's ID                                  |
| 24     | 1      | this share's number, 1 to N                          |
| 25     | 1      | N, the number of shares                              |
| 26     |        | share body                                           |

- The **key material** is what a whole key holds after its header (see each version above).
- Shares 1 to N−1 are fresh random bytes from the same hardware sources. Share N is the key material XOR all of
  them. So the XOR of all N share bodies is the key material.
- Any N−1 shares are uniformly random whatever the key is: they reveal nothing about it, however much computing
  power is used. This is the same information-theoretic argument as for the pad itself.
- The order doesn't matter (XOR is commutative). The number and count are there so pnp can refuse an incomplete
  set, or the same share given twice, instead of producing garbage.

## Protected keys

With `--protect`, a key or share carries a 52-byte **protection block** after its header, and its body (the key
material, or the share body) is encrypted. The magic says so: `PNPKP003` for a protected key, `PNPSP003` for a
protected share (`PNPKP002`, `PNPSP002` in version 002). The ciphertext is unchanged.

| Offset (after the 24- or 26-byte header) | Length | Protection block                              |
|-----------------------------------------:|-------:|-----------------------------------------------|
| 0                                        | 4      | Balloon space cost: 64-byte blocks (LE32)     |
| 4                                        | 4      | Balloon rounds (LE32)                         |
| 8                                        | 4      | Argon2id memory in KiB (LE32)                 |
| 12                                       | 4      | Argon2id passes (LE32)                        |
| 16                                       | 4      | Argon2id lanes (LE32)                         |
| 20                                       | 16     | salt (random for each encryption)             |
| 36                                       | 16     | check value                                   |

The body follows: the same bytes as an unprotected key or share body, XORed with a ChaCha20 keystream.

```
b      = Balloon-BLAKE2b(passphrase, salt, space cost, rounds, delta = 3)   (64 bytes)
a      = Argon2id(password = b, salt, memory, passes, lanes, no secret, no associated data, 64 bytes)
key    = a[0..31]
check  = a[32..47]
nonce  = LE32(share number, or 0 for a whole key) || 8 zero bytes
body   = (key material) XOR ChaCha20(key, nonce, block counter from 0)      (RFC 8439)
```

- **Balloon** (Boneh, Corrigan-Gibbs and Schechter, 2016, Algorithm 1) with BLAKE2b-512 and 64-byte blocks. Every
  hash is BLAKE2b-512(LE64(counter) || inputs), with the counter starting at 0 and counting every hash. Expand:
  block 0 = hash(passphrase || salt), block m = hash(block m−1). Then for each round t and each block m: block m =
  hash(block m−1 (cyclically) || block m), and three times (i = 0, 1, 2): other = hash(salt || LE64(t) || LE64(m) ||
  LE64(i)) read as a little-endian integer, mod the number of blocks; block m = hash(block m || block other). The
  result is the last block.
- **Argon2id** is version 0x13 from RFC 9106. pnp makes one lane per CPU of the encrypting computer (at most 64)
  and computes the lanes in parallel threads. The lanes are a parameter of the hash, so the same number is used to
  decrypt, on any computer: one with fewer cores computes them a few at a time, more slowly, with the same result.
  They don't change an attacker's work per guess, which is set by the memory and passes.
- The passphrase is the bytes typed (or the first line of `--passphrase-file`, without its `\n` or `\r\n`),
  with no Unicode normalisation.
- All the shares of one encryption have the same protection block (same salt, so the passphrase is hashed once);
  the nonce keeps their keystreams apart. A new encryption gets a new salt, so a key and nonce are never reused.
- The check value lets pnp reject a wrong passphrase before decrypting anything. Changing the settings or the salt
  changes the key and so fails the check. Damage to the encrypted body isn't caught here but by the
  [integrity check](#the-integrity-check), as for an unprotected key.
- pnp accepts Argon2id memory from 8 MiB to 64 GiB, up to 64 lanes, up to 1 GiB for Balloon, and up to 16 passes
  or rounds, so a damaged or hostile key can't make it allocate terabytes or run for days. It writes 1 GiB with
  2 passes and 16 MiB with 2 rounds by default (`--kdf-memory` sets the Argon2id memory; Balloon gets 1/64 of it,
  at most 16 MiB). Before hashing, it checks that much memory is free (`MemAvailable` in `/proc/meminfo`) and
  stops with a message if not, rather than swapping for hours.
- ChaCha20 has a 32-bit block counter, so one keystream covers 256 GiB: `--protect` refuses key material larger
  than that.
- **This layer is only computationally secure.** It makes a stolen key file expensive to use; it isn't part of
  the information-theoretic guarantee, which rests on the pad, the one-time MAC and the shares alone.

Unwrapping a protected key or share without pnp, in Python (with `argon2-cffi` and `cryptography`):

```python
import hashlib
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

def balloon(pw, salt, s, t):
    cnt = 0
    def h(*parts):
        nonlocal cnt
        x = hashlib.blake2b(cnt.to_bytes(8, "little"), digest_size=64)
        for p in parts:
            x.update(p)
        cnt += 1
        return x.digest()
    buf = [h(pw, salt)]
    for m in range(1, s):
        buf.append(h(buf[m - 1]))
    for r in range(t):
        for m in range(s):
            buf[m] = h(buf[(m - 1) % s], buf[m])
            for i in range(3):
                idx = h(salt, r.to_bytes(8, "little") + m.to_bytes(8, "little") + i.to_bytes(8, "little"))
                buf[m] = h(buf[m], buf[int.from_bytes(idx, "little") % s])
    return buf[s - 1]

def unwrap(data, passphrase):
    """a protected key or share file's bytes -> its key material (or share body), as if unprotected"""
    share = data[:7] == b"PNPSP00"
    assert share or data[:7] == b"PNPKP00"
    hdr = 26 if share else 24
    p = data[hdr:hdr + 52]
    blocks, rounds, kib, passes, lanes = (int.from_bytes(p[i:i + 4], "little") for i in (0, 4, 8, 12, 16))
    salt, check = p[20:36], p[36:52]
    a = hash_secret_raw(balloon(passphrase, salt, blocks, rounds), salt, passes, kib, lanes, 64, Type.ID)
    assert a[32:48] == check, "wrong passphrase"
    nonce = (data[24] if share else 0).to_bytes(4, "little") + bytes(8)
    # the library takes the 32-bit block counter (0) before the 12-byte nonce
    return Cipher(algorithms.ChaCha20(a[:32], bytes(4) + nonce), None).decryptor().update(data[hdr + 52:])
```

Then use `unwrap(...)` in place of `key[24:]` (or of each `s[26:]`) in the example under
[Decrypting without pnp](#decrypting-without-pnp). The pure-Python Balloon is slow at pnp's default 16 MiB
(minutes).

## Pairs and groups

The files of [group.md](group.md). Numbers are little-endian. Member numbers in files are 0-based (shown 1-based).
Every key file is 0600 in 0700 folders, and its modification and access times are reset to the group's fixed time
after every write.

**A group's folder** on a cylinder is `pnp-group-<group ID in hex>/`, or `pnp-group-<group ID in hex>-g<N>/` for
generation N ≥ 2 (after a re-meeting):

```
group                   the roster and settings (below), rewritten atomically
kills/                  notices received (<ID>.pnp-kill) and what pnp has checked of each (<ID>.state)
set-<key set ID>/       one folder per key set:
  pool.A-B              the pad from member A to member B (1-based), for seals and messages
  recv.A                what has arrived from A
  sign                  my signing functions (groups)
  verify.A, sused.A     A's verify functions as I hold them, and what each of A's slots signed (groups)
```

**group** (128-byte header, then the members, the bitmaps and the key sets):

```
 0  8  "PNPGR001"                   36  2  time zone, minutes east of UTC (signed)
 8 16  group ID                     38  2  key sets
24  4  generation                   40  4  dispute period in days (0: keep verify keys)
28  1  members (2-255)              44  4  clock guard: the latest day seen (days since 1970-01-01, signed)
29  1  me                           48  4  the day it was made
30  1  ω (cheaters tolerated)       52 12  zero
31  1  l_max (hand-ons)             64 64  group name, NUL-terminated (empty when anonymous)
32  1  kill threshold
33  1  grace days
34  1  flags: 1 anonymous, 2 every message signed
128     members × 32 bytes (names, NUL-terminated; empty when anonymous), the "left" and "expelled" bitmaps
        (32 bytes each), then 64 bytes per key set:
        0 16 ID; 16 kind (0 normal, 1 emergency); 17 state (0 active, 1 replaced, 2 killed, 3 closed);
        18 reason (1 compromised, 2 ended); 20 4 first day; 24 4 last day (indefinite: INT32_MIN, INT32_MAX);
        28 4 signature slots per member; 32 4 k; 36 4 items per pool direction; 40 8 pad bytes per direction;
        48 4 suspect since (day); 52 suspect member; 56 4 suspect slot
```

**pool.A-B:**

```
 0  8  "PNPPL001"     24 from, 25 to (0-based)     40 8 pad bytes      56 8 zero
 8 16  key set ID     32 4 items  36 4 next item   48 8 next offset
 64    items × 24 bytes: a 16-byte locator and an 8-byte offset mask; then the pad bytes
```

Each seal or message uses the next item: its locator, and pad from the next offset (a 32-byte MAC key, then as
many bytes as the message). Both are reserved and fsynced before anything is read, and wiped as they're used.

**recv.A:** `"PNPRV001"`, items (4), ranges (4), a bitmap of items received, then the pad ranges used (offset and
length, 8 bytes each). An item or range already used is refused.

**A seal** (40 bytes): locator (16), the offset XOR the item's mask (8), tag (16).
Tag = MAC(k, s) over `"PNPSE001" | key set ID | from | to | item (4) | length (8) | the file`, with (k, s) the
item's 32 key bytes, fixed up like a key's MAC key (top bits cleared).

**A message:** locator (16), offset XOR mask (8), then the frame XOR the pad, then a 16-byte tag. The tag is the MAC
over `"PNPGM001" | key set ID | from | to | item | length (8) | the frame`. The frame, only ever seen decrypted:

```
"PNPGF001" | group ID | generation (4) | from | recipients (1) | each recipient | message ID (16)
| flags (1: signed, 2: padded) | kill notices: length (4) + bytes | file name: length (2) + bytes
| content: length (8) + bytes | when signed: length (4) + the signature over everything before it
| when padded: P zero bytes | P (8)
```

**Padding** (`--send --pad`): the frame ends with P zero bytes and then P, chosen so the message file has the size
asked for (`--pad=SIZE`), or the next power of two of at least 4 KiB (`--pad`). The padding is inside the
encryption and the MAC like the rest of the frame, and outside the signature. A receiver checks the padding bytes
are zero and that P fits, then reads the frame as if the padding weren't there. pnp before 0.1.1-alpha.7 refuses a
padded frame (unknown flag), and so receives nothing from it.

A received signed message is kept as `NAME.pnp-signed`: the decrypted frame, so its signature can be checked again
and shown to others.

**sign** (48-byte header): `"PNPSG001"`, key set ID, me, N (members − 1), k (4), slots (4), next slot (4), zero;
then per slot N²k functions of 49 bytes. A function is K (16 bytes, below 2^127 − 1), A (two 16-byte rows) and c
(1 byte, two bits). Function r of a slot belongs to the block of recipient r / (N·k).

**verify.A** (40-byte header): `"PNPVF001"`, key set ID, signer, me, N, zero, k (4), slots (4), zero; then per slot N
sets (one from each of the signer's recipients, in member order) of k entries: position (4) and function (49).

**A signature** (`.pnp.sig`): `"PNPUS001"`, key set ID (16), signer (1), N (1), zero (2), slot (4), k (4), then the
N²k 2-bit tags, four to a byte. Each tag is (parity(A0 & x) | parity(A1 & x) << 1) XOR c, with x = h_K(M) and M =
`"PNPUS001" | key set ID | signer | slot (4) | length (8) | the file`. h_K is the MAC's polynomial with s = 0.

**A kill notice** (`.pnp-kill`):

```
 0  8 "PNPKL001"   24 16 notice ID   40 scope (1 key sets, 2 a member, 3 the group, 4 leaving)   41 member
 8 16 group ID                       42 reason   43 key sets (n)   44 4 suspect day   48 suspect member
                                     52 4 suspect slot   56 n × 16 key set IDs
then: signatures (1), each: signer, kind (1 group signature, 2 seal), length (4), the bytes; each covers bytes 0..55+16n
```

**Courier drives, self drives and kill cards** are raw partitions (GPT type `ec8e96c1-785d-4e11-b871-78e0064ee05e`)
with no filesystem:

```
 0 8 "PNPCR001"   9 owner     11 round   13 3 zero        32 4 generation   40 8 where the records end
 8 role (0 courier, 1 self, 2 kill card)  10 visiting   12 done   16 16 group ID   36 4 zero   48 8 capacity
then records: type, from, to, signer (1 each), key set (2), zero (2), length (8), the data, and a 32-byte BLAKE2b
of the record's header and data (it catches a bad drive or copy, not an attacker)
```

Record types: 1 roster (the group file), 2 a member's random contribution to a pair's two pools, 3 a signer's own
functions, 4 a signer's block for one recipient, 5 a recipient's set for another, 6 a test signature, 7 a test
seal, 8 a file of a kill card (name length (2), name, the bytes). A kill card holds the group file and the emergency
signing file (groups) or emergency pool (pairs), with only its own half of the emergency slots.

## PNP Remote

The files of [remote.md](remote.md): computationally secure only, each with its own magic so that none is ever
taken for a Native file. Numbers are little-endian; days are counted from 1970-01-01 (UTC). Labels are UTF-8, 1-64
bytes, zero-padded.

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
protection block of [Protected keys](#protected-keys), then everything after the magic under ChaCha20 (the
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

## Version 001

pnp 0.1.0-alpha.2 and older wrote version 001: the same 24-byte headers with magics `PNPCT001` and `PNPKY001`,
then the body (ciphertext: plaintext XOR pad; key: the pad), with no MAC key, no tag and no shares. pnp still
decrypts these, with a note that changes to them can't be detected, but never writes them.

## Decrypting without pnp

The format is simple enough to undo by hand. For example, in Python, checking the integrity check too (for a key
or shares locked with `--protect`, unwrap them first: see [Protected keys](#protected-keys)):

```python
P = 2**127 - 1

def mac(k, s, msg):
    acc = 0
    for i in range(0, len(msg), 8):
        acc = (acc + int.from_bytes(msg[i:i + 8], "little")) * k % P
    acc = (acc + len(msg)) * k % P
    return (acc + s) % P

ct = open("FILE.pnp", "rb").read()
key = open("FILE.pnp.key", "rb").read()
assert key[:7] == b"PNPKY00" and key[8:24] == ct[8:24]
material = key[24:]
# with shares instead of a key, replace the two lines above by these, XORing the share bodies (here three):
#   shares = [open(f"FILE.pnp.key.{i}", "rb").read() for i in (1, 2, 3)]
#   assert all(s[:7] == b"PNPSH00" and s[8:24] == ct[8:24] and s[25] == len(shares) for s in shares)
#   material = bytes(len(shares[0]) - 26)
#   for s in shares:
#       material = bytes(a ^ b for a, b in zip(material, s[26:]))
if ct[:8] == b"PNPCT003":  # a container: the range prefix says where the file is
    data, n = ct[24:], len(ct) - 24
    off, length = int.from_bytes(material[:8], "little"), int.from_bytes(material[8:16], "little")
    assert off < n and length + 16 <= n and len(material) - 64 in (length, n)
    k, s = int.from_bytes(material[16:32], "little"), int.from_bytes(material[32:48], "little")
    rng = bytes(data[(off + i) % n] for i in range(length + 16))
    plain = bytes(a ^ b for a, b in zip(rng[:length], material[64:]))
    tag = int.from_bytes(bytes(a ^ b for a, b in zip(rng[length:], material[48:64])), "little")
    assert mac(k, s, ct[8:24] + material[:16] + plain) == tag, "integrity check failed"
else:  # version 002
    assert ct[:8] == b"PNPCT002"
    k, s, pad = int.from_bytes(material[:16], "little"), int.from_bytes(material[16:32], "little"), material[32:]
    plain = bytes(a ^ b for a, b in zip(ct[24:-16], pad))
    assert mac(k, s, ct[8:24] + plain) == int.from_bytes(ct[-16:], "little"), "integrity check failed"
open("FILE", "wb").write(plain)
```
