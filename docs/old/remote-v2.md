> [!IMPORTANT]
> **Retired in pnp 0.1.1-alpha.17 (2026-12-05). Replaced by [Remote v3](../remote.md#remote-v3-hard-to-trace-hard-to-fake-hard-to-break)
> in [remote.md](../remote.md).** This is the section of remote.md that described Remote v2 (0.1.1-alpha.11 to
> 0.1.1-alpha.16) and what it added to v1, as it stood in 0.1.1-alpha.16; its byte layouts are in
> [remote-v2-format.md](remote-v2-format.md). pnp 0.1.1-alpha.17 and later neither write nor read v2 files. Kept as a
> record of Remote's development: remote.md ("Remote v1 and v2, retired") says why v2 was replaced.

# PNP Remote v2 (retired)

## Remote v2: hard to trace, hard to fake, hard to break

Remote v2 (since 0.1.1-alpha.11, and the only version since 0.1.1-alpha.13) keeps v1's model and changes its formats
([remote-format.md](../remote-format.md)). "Hard", never "impossible": every line is computational and rests on
something named.

| | Means | Carried by | Rests on |
| --- | --- | --- | --- |
| Hard to trace | an observer can't read who sent a package from it, or whether it was sent with a paired bundle or a drop bundle | the sealed signature header, one package magic, the same size for paired and drop packages, size buckets, random bundle IDs | the package key staying secret (the four KEMs) |
| Hard to fake | nobody passes as someone else, sends a package the recipient accepts without being its intended sender, or passes one package off as another | fingerprints checked out of band, composite Ed25519 + SLH-DSA signatures (both must verify) over the encrypted container and the header (recipient's bundle, key, all four ciphertexts), bundles made for one identity, the tag | SLH-DSA (SHAKE256) **or** Ed25519 (SHA-512) holding, SHAKE256 **or** SHA-512 for the fingerprints, and the sender's private identity staying private |
| Hard to break | the contents stay secret | four KEMs (codes, two kinds of lattice, curves) in two layers, each with its own combiner, cipher and tags, each in its own process; single-use paired keys, slots destroyed after use | one of the four KEMs holding, with its layer's combiner (SHAKE256 inside, BLAKE2b outside) and cipher (ChaCha20 inside, BLAKE2b outside) |

**What "hard to trace" doesn't cover.** Every package carries its bundle's ID and its key's number in the clear (the
recipient needs them to find the private key). So packages sent with one bundle can be linked to each other and
counted, and anyone who has seen a paired bundle (it names its owner, and the identity it was made for) can tell from
a package who sent it and to whom. A drop package names only the drop bundle, so its sender stays hidden either way.
Replacing the clear ID and number with a random tag per key is on the list (TODO.md).

None of the three survives a practical P = NP algorithm: v2 changes nothing there, and nothing public-key does.

**What the curve adds, and what it doesn't.** Against a quantum computer X25519 and Ed25519 fall (Shor's algorithm),
and the three post-quantum KEMs and SLH-DSA carry the whole load, as in v1. They are there for the other failures:

| If... | Remote v1 (retired) | Remote v2 |
| --- | --- | --- |
| better attacks arrive | holds while one of three KEMs holds | holds while one of four holds |
| a quantum computer arrives | about 128-bit security | the same (X25519 and Ed25519 gone) |
| one family of hard problem collapses | holds | holds |
| codes and lattices both collapse, to a classical attacker | falls | holds while X25519 holds |
| a flaw shared by pnp's three post-quantum implementations | falls | holds while X25519 holds |
| a flaw in pnp's SLH-DSA (forgery) | signatures fall | hold while Ed25519 holds (classical attacker) |
| a coding mistake in pnp's combiner, cipher or MAC (a wrong length, offset or input) | falls | holds while the other layer's code is right and one of its KEMs holds (since 0.1.1-alpha.15) |
| SHAKE256 weakened (signatures, fingerprints) | fall | hold while Ed25519 and SHA-512 hold |
| SHA-512 weakened | not used | hold while SLH-DSA and SHAKE256 hold |
| practical P = NP | falls | falls |

The SHAKE256 row holds because Ed25519 signs two digests of what is signed, SHA3-512 and SHA-512 side by side, and
every fingerprint is a SHAKE256 half and a SHA-512 half side by side (64 bytes, 40 words): forging either then means
a collision, or a second preimage, in both hash families at once (concatenation keeps collision resistance while
either hash has it; docs/research.md, hash combiners). With one hash broken outright, a fingerprint is as strong as
the other's 256-bit half. The pair is a hedge, not extra strength: two hashes side by side are about as strong as the
stronger one, not as both together (Joux, CRYPTO 2004). Until 0.1.1-alpha.13 Ed25519 signed the SHA3-512 digest alone and fingerprints were
SHAKE256 alone, so this row didn't yet hold.

Until 0.1.1-alpha.14, SHAKE256 was the one key combiner: a weakness that broke it as a random oracle would have
exposed every package. Since 0.1.1-alpha.15 there are two (below): SHAKE256 for the inner layer, BLAKE2b for the
outer, so such a weakness exposes one layer.

**Packages.** Paired and drop packages share one layout and one magic (`PNPRE002`). After the clear header (bundle
ID, key number, the four ciphertexts, the container size) comes the **sealed signature header**: the kind of
contents (one file or several), the sender's public keys and name, and the sender's composite signature, all
encrypted with the package key, and followed by a **tag of its own** (a one-time MAC under a key from the same
derivation), which the recipient checks before reading a byte of it. The signature covers the clear header, the
sender's keys and name, and the **encrypted** container, so the recipient checks it before decrypting anything. Signing the header ties the
signature to this bundle, this key and these ciphertexts: the recipient can't re-encrypt a signed package to someone
else as if it had been sent to them, and an outsider can't swap the signature, which is sealed and under the tag
(docs/research.md, Davis 2001).

Receiving goes in this order: the private bundle; the four decapsulations; the sealed header's tag (any change to
the sealed header gives this one error, so the errors can't be used to read it byte by byte); the sealed header (for
a paired bundle, the sender must be the identity the bundle was made for, or the package is refused before its
container is read; no error repeats a name from the sealed header before the signature checks out);
**pass 1**, one read of the encrypted container to check the tag and then both signatures, decrypting nothing;
**pass 2**, decrypting into hidden part files, which are put in place only if pass 2 read exactly the bytes pass 1
checked. No plaintext from an unauthenticated package is written anywhere, at the price of reading the package
twice. Replies work on paired packages too now (`--reply N`).
