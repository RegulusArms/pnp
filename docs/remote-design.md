# PNP Remote: Layered Defence Against Computational Security Degradation

> **Since 0.1.1-alpha.15** the key encapsulations no longer meet in one combiner: they are split between two layers,
> each with its own combiner, cipher and tags, each run in its own process, so that the layers are independent in
> code as well as in mathematics. This document keeps the single-combiner design it was written for; the current
> layout is in [remote.md](remote.md) ("Two layers") and [remote-format.md](remote-format.md) ("Packages").

## Abstract

PNP Remote lets two people exchange files confidentially without ever meeting, and it is built to lose security
gradually rather than all at once as computational hardness erodes. It is deliberately weaker than PNP Native, the
one-time-pad mode: Remote is **computationally secure only** and sits outside pnp's P = NP claim.

The design does not try to predict which assumption fails first. It stacks six independent layers: three key
encapsulations from two unrelated families of hard problems, a hash combiner that needs all three broken, a 256-bit
symmetric layer, hash-based signatures, single-use or short-lived keys, and memory-hard locks on private keys at
rest. Each layer names the attack it makes more expensive.

The target is economic. If an adversary can't be denied the answer, deny them an affordable one: every package
should be its own expensive problem, with no shared shortcut and no single point of mathematical failure.

> When you can meet, eliminate the mathematical problem. When you cannot meet, make the mathematical problem as
> expensive as possible.

How to use Remote is in [remote.md](remote.md); the byte layouts are in [remote-format.md](remote-format.md); sources are in
[research.md](research.md).

This document describes Remote v1's layers, on which v2 and then v3 were built (v1 was retired in 0.1.1-alpha.13 and
v2 in 0.1.1-alpha.17: pnp no longer makes or reads their files). Remote v3 adds sntrup1277 and ECDH P-384 beside
Classic McEliece (in an outer layer of its own, since 0.1.1-alpha.15 the KEMs run in two layers) and ECDSA P-384 and
ML-DSA-87 beside every SLH-DSA signature, and seals the sender inside every package;
[remote.md](remote.md#remote-v3-hard-to-trace-hard-to-fake-hard-to-break) gives what that changes in each tier of
degradation below (nothing, in tier D4, practical P = NP). v2 (X25519 and Ed25519 as the classical parts) is in
[old/remote-v2.md](old/remote-v2.md).

## 1. Threat model: four tiers of degradation

The adversary records every package today and may decrypt it years later ("harvest now, decrypt later"). Remote
treats degradation as four tiers of increasing severity:

| Tier | What happens | Example |
| --- | --- | --- |
| D1. Incremental cryptanalysis | Known attacks get somewhat cheaper; exponents shrink by a few bits | Better information-set decoding, lattice sieving |
| D2. Quantum computing | Shor breaks factoring and discrete logs; Grover gives square-root search speedups | A large fault-tolerant quantum computer |
| D3. Collapse of one hardness family | One whole class of problem becomes easy | A polynomial attack on structured lattices |
| D4. P = NP, practically | Every efficiently checkable secret can be found | A practical c·n^k algorithm for NP |

**Cost metric.** Security is measured as the attacker's cost to recover one package's plaintext, written as log2
of the work:

```math
\lambda = \log_2 \big( \text{cost of the cheapest attack on one package} \big)
```

A design degrades gracefully if each tier lowers λ by a bounded amount, not to zero, and if breaking one package
doesn't lower the cost of the next. Remote aims for that through D1 to D3. At D4 no computational scheme can
promise it (section 10).

## 2. Architecture

A package passes through six layers, and each one defends against a different failure. Layers 1 and 2 hedge
across mathematical families, layer 3 carries the data, layer 4 binds identities, and layers 5 and 6 limit what any
single break or theft is worth.

```
Layers 4, 5    +----------------------------------------------------------+
               |   One single-use key from the recipient's signed bundle  |
               |   (owner's SLH-DSA signature checked; fingerprint        |
               |    compared out of band)                                  |
               +----------------------------------------------------------+
                         |                  |                  |
Layer 1        +------------------+ +----------------+ +----------------+
               | Classic McEliece | | FrodoKEM-1344  | | ML-KEM-1024    |
               | 8192128          | | plain LWE      | | module LWE     |
               | random codes     | |                | |                |
               +------------------+ +----------------+ +----------------+
                         | ss_M             | ss_F             | ss_K
Layer 2        +----------------------------------------------------------+
               |                    SHAKE256 combiner                     |
               |   3 secrets + header + all ciphertexts + key hashes      |
               +----------------------------------------------------------+
                                            | cipher key, MAC key, tag pad
Layer 3        +----------------------------------------------------------+
               |            ChaCha20 container + one-time MAC             |
               |   256-bit key used once; size padded to a power of two   |
               +----------------------------------------------------------+
                                            |
Layer 4        +----------------------------------------------------------+
               |      Sender signs the package (SLH-DSA-SHAKE-256s)       |
               +----------------------------------------------------------+
                                            | package travels
Layers 5, 6    +----------------------------------------------------------+
               |   Recipient decrypts: private keys locked at rest        |
               |   (Balloon + Argon2id); key slot zeroed after use        |
               +----------------------------------------------------------+
```

The recipient's key feeds three independent encapsulations; their secrets meet only in the combiner, so the cipher
key falls only if all three KEMs fall.

## 3. Layer 1: three key encapsulations, two families of hard problem

Each package encapsulates a fresh 32-byte secret to three KEMs at once. They rest on problems from two unrelated
areas of mathematics, coding theory and lattices, and none of them has the periodic group structure that Shor's
algorithm exploits.

| KEM | Hard problem | Public key | NIST category |
| --- | --- | --- | --- |
| Classic McEliece 8192128 | Decoding a random-looking binary linear code | 1,357,824 bytes | 5 |
| FrodoKEM-1344-SHAKE | Plain (unstructured) Learning With Errors | 21,520 bytes | 5 |
| ML-KEM-1024 (FIPS 203) | Module Learning With Errors | 1,568 bytes | 5 |

Category 5 means each is designed to be at least as hard to break as exhaustive key search on AES-256. For
Classic McEliece, the structural attacks published in 2026 put the estimates below that claim (section 3.1).

### 3.1 Classic McEliece: syndrome decoding

Parameters: code length n = 8192, dimension k = n − mt = 6528, error weight t = 128, field GF(2^13). The public key
is a parity-check matrix H of size (n − k) × n that hides a binary Goppa code. Encapsulation picks a random error
vector e and sends its syndrome:

```math
c = H e^{\top}, \qquad e \in \mathbb{F}_2^{8192}, \quad \mathrm{wt}(e) = 128
```

Recovering e from (H, c) without the Goppa structure is the syndrome decoding problem, NP-complete in the worst
case (Berlekamp, McEliece and van Tilborg, 1978). The simplest generic attack, Prange's information-set decoding,
needs about this many iterations:

```math
N_{\text{Prange}} \approx \frac{\binom{n}{t}}{\binom{n-k}{t}} = \frac{\binom{8192}{128}}{\binom{1664}{128}} \approx 2^{300}
```

Later algorithms (Stern, MMT, BJMM) lower this. Grover search speeds up the iteration loop by at most a square
root, roughly 2^150 quantum iterations for Prange. These are back-of-envelope iteration counts computed from the
formula above for illustration, not the submission's own security estimate.

**Against degradation:** for decades cryptanalysis shaved the exponent only gradually (D1), and quantum gives a
square root at best (D2). That changed in 2026. Until then the one known structural distinguisher for Goppa codes
worked only on high-rate codes, far from these parameters (ref 4: for n = 8192 only Goppa polynomials of degree
below 20, a rate above 0.968, against degree 128 and a rate of 0.797 here); Ghoshal, Ishai, Jain and Sun then gave a
classical quasipolynomial distinguisher that, by their abstract, applies to every Classic McEliece parameter set
considered by NIST, with improved but not yet practical concrete estimates. Key-recovery attacks built on it
followed. Their estimates are heuristic and disputed: one abstract (Vedenev) gives about 2^90 to 2^101 bit
operations across the parameter sets with memory access not counted; one (Saarinen) gives 2^137.48 for
mceliece8192128, conditional and without memory traffic; one (Weis) puts a single run at 2^107 to 2^117 across the
sets when memory access is charged, and says none of it is close to practical; one (Apon) argues that Vedenev's
algorithm as first written costs more than 2^1500 for mceliece8192128, which Vedenev's later revision says doesn't
apply to it. Nothing has been run at full size. Against a claimed level far above these figures, McEliece 8192128 is
no longer the conservative anchor this design took it for. pnp's position doesn't change: all four KEMs must fall,
and the other three are unaffected (docs/research.md, "Classic McEliece in 2026"; what was read was the abstracts
only).

### 3.2 FrodoKEM: plain LWE

The public key is a random matrix A ∈ Z_q^(n×n) with n = 1344 and q = 2^16, plus a noisy product:

```math
B = A S + E \pmod{q}, \qquad S, E \leftarrow \chi^{\,n \times \bar{n}}
```

Recovering S from (A, B) is Learning With Errors. A has no ring or module structure, so FrodoKEM is the
conservative lattice choice: an attack that exploits algebraic structure (D3 against structured lattices) does not
apply to it.

### 3.3 ML-KEM: module LWE

The same equation over the ring R_q = Z_q[X]/(X^256 + 1), with q = 3329 and module rank 4:

```math
\mathbf{t} = \mathbf{A}\mathbf{s} + \mathbf{e}, \qquad \mathbf{A} \in R_q^{4 \times 4}
```

The structure makes ML-KEM small and fast, and it is the NIST standard with the most scrutiny. In pnp it adds a
third independent instance at little cost.

### 3.4 Why three

If the three problems fail independently with probabilities p_M, p_F and p_K, the probability that all three fail
is their product:

```math
\Pr[\text{all three break}] = p_M \cdot p_F \cdot p_K \;\le\; \min(p_M, p_F, p_K)
```

FrodoKEM and ML-KEM are both LWE, so their failures are correlated. McEliece is the independent hedge: no known
result links decoding codes to lattice problems.

## 4. Layer 2: the combiner

The three shared secrets are hashed together with everything public about the exchange, so the package key stays
secret while any one KEM holds. From [src/remote.c](../src/remote.c):

```math
k_{\text{enc}} \,\|\, k_{\text{mac}} \,\|\, p_{\text{tag}} = \mathrm{SHAKE256}_{80}\big(\texttt{"PNP Remote v1"} \,\|\, ss_M \,\|\, ss_F \,\|\, ss_K \,\|\, \mathit{hdr} \,\|\, h(pk_M) \,\|\, h(pk_F) \,\|\, h(pk_K)\big)
```

Here hdr is the package header (bundle ID, key number, all three ciphertexts, container size) and h is SHA3-256.
The 80 output bytes split into a 32-byte ChaCha20 key, a 32-byte MAC key and a 16-byte tag pad.

**Why it holds if one KEM holds.** Model SHAKE256 as a random oracle. If even one input secret, say ss_M, is unknown
and uniform to the attacker, the output is uniform and independent of everything else the attacker sees. The
attacker's advantage is bounded by the best attack on any single KEM plus the chance of guessing an oracle query:

```math
\mathrm{Adv}_{\text{combined}} \;\le\; \min_{i \in \{M,F,K\}} \mathrm{Adv}_i \;+\; \frac{q_H}{2^{256}}
```

where q_H is the number of hash queries the attacker makes.

**Why the ciphertexts and public keys go in.** Hashing only the secrets would let an attacker who breaks one KEM
swap that KEM's ciphertext and fiddle with the result. Binding every ciphertext and a hash of every public key ties
the key to this exact package for this exact recipient, the standard defence for KEM combiners under
chosen-ciphertext attack.

**Against degradation:** this is the layer that turns three hedges into one. D3 (one family collapses) costs
nothing: the surviving KEM keeps the key uniform. SHAKE256 itself only faces Grover-style generic attacks under D2,
leaving about 2^128 quantum work for a 256-bit preimage.

## 5. Layer 3: bulk encryption and integrity

The file is encrypted with ChaCha20 under a 256-bit key that is used exactly once, then authenticated with pnp's
Wegman-Carter one-time MAC (encrypt-then-MAC).

**Container.** The plaintext is padded into a container whose size is a power of two (at least 1 MiB, or
`--size`): its length, the file, then zeros. An observer learns the size bucket, not the file's length.

**Encryption.** ChaCha20 with nonce 0 is safe here because each key encrypts one package only:

```math
C = P \oplus \mathrm{ChaCha20}(k_{\text{enc}}, \text{nonce} = 0)
```

The best known attack on a 256-bit key is brute force: 2^256 classical, and about 2^128 quantum with Grover.

**Integrity.** The MAC key is k_mac = (k, s), two values below p = 2^127 − 1. The message M (header ‖ ciphertext)
is cut into 8-byte blocks m_1 … m_L, evaluated as a polynomial at k with its byte length as the last coefficient,
and the tag is masked twice ([src/mac.c](../src/mac.c)):

```math
\tau = \Big( \sum_{i=1}^{L} m_i \, k^{\,L-i+2} + |M| \, k + s \bmod p \Big) \oplus p_{\text{tag}}
```

For a uniformly random key, a forger who changes the message succeeds with probability at most:

```math
\Pr[\text{forgery}] \;\le\; \frac{L + 1}{2^{127} - 1}
```

about 2^−90 per attempt even for a 1 TiB package. On a Native pad this bound is information-theoretic. In Remote
the MAC key comes from the combiner, so the bound holds only while the combiner's output stays secret: the MAC adds
no new assumption, and it can't fall before the encryption does.

**Against degradation:** symmetric primitives lose at most half their key length to quantum search (D2), so
256-bit keys keep about 128 bits. No public-key structure is involved.

## 6. Layer 4: hash-based identity signatures

Identities sign with SLH-DSA-SHAKE-256s (FIPS 205), whose security rests only on properties of the SHAKE256 hash
function: no number theory, no lattices, no codes. Bundles, packages, drop bundles, files and messages are all
signed this way.

**Construction, in brief.** A hypertree of Merkle trees authenticates many FORS few-time signature keys, and each
FORS key is built from WOTS+ hash chains. Forging requires one of:

- a second preimage, or a collision in the targeted sense, on SHAKE256 at n = 32 bytes;
- reusing a FORS key often enough to leak it, which the standard bounds by limiting each identity to 2^64
  signatures.

Generic attacks on a 256-bit hash cost about 2^256 classically and about 2^128 with Grover. Signatures are large
(29,792 bytes) and slow to make (a few seconds), and that cost buys a signature scheme with the fewest assumptions
on offer.

**Fingerprints.** An identity's fingerprint is the full 256-bit hash:

```math
\mathrm{fp} = \mathrm{SHAKE256}_{32}\big(\texttt{"PNP identity v1"} \,\|\, pk\big)
```

It is never shortened. Faking an identity with a matching fingerprint means finding a second preimage, about 2^256
work classically. A person compares the fingerprint once, over a second channel (in person, by phone, or carried on
a Native pad from a meeting).

**What signatures defend.** Without them, an attacker could swap a bundle for one whose private keys they hold: a
man-in-the-middle attack that needs no cryptanalysis at all. Signatures move that attack back onto the hash
function.

**Against degradation:** hash functions are the primitives least affected by D1 to D3. Grover halves the exponent
(D2) and leaves about 128 bits. When the public identity is carried on a Native pad, the only computational link
left in the trust chain is the signature itself.

## 7. Layer 5: key lifecycle

Keys are single-use or short-lived, so a successful attack opens one package (or one period's packages), never a
whole correspondence.

**Paired bundles: one key, one package.** A recipient makes N independent key triples for one correspondent. Each
triple comes from its own randomness: its own Goppa code, its own lattice matrices. The sender records a key as used
before writing anything, and the recipient overwrites its private slot with zeros after decrypting. For an archive
of M packages, the attacker's total cost is:

```math
\mathrm{Cost}(M) = \sum_{j=1}^{M} \mathrm{Cost}(\text{break key}_j) \approx M \cdot 2^{\lambda}
```

No precomputation is shared across keys, so the cost grows linearly with the number of packages instead of being
paid once. Under D1, where attacks get cheaper but stay exponential, this multiplier is what keeps a large archive
expensive.

**Forward secrecy against key theft.** Once a slot is destroyed, stealing the private bundle reveals nothing about
packages already read. An attacker who wants old packages must break the mathematics, not the endpoint.

**Drop bundles: one key per period.** Strangers can't coordinate single-use keys, so a drop bundle holds one key
per period (7 days by default). Reuse within a period rests on each KEM's IND-CCA2 security. Each private half is
destroyed after its period plus a grace window (7 days by default), or earlier with `--retire-drop`. What one broken
or stolen drop key opens is bounded:

```math
\text{exposure}(\text{one drop key}) \le \text{packages sent in one period}
```

**Bundle expiry.** Paired bundles expire after a year by default, so unused keys don't sit around indefinitely.

**Against degradation:** this layer doesn't make any single key harder to break. It makes each break worth less:
under every tier up to D4, the attacker still pays per key.

## 8. Layer 6: private keys at rest

Private identities, private bundles and private drop bundles can be locked with `--protect`, so a stolen key file
costs the thief a memory-hard search per passphrase guess. This layer defends against endpoint theft, not
cryptanalysis.

**Derivation.** The passphrase goes through two memory-hard functions in series, then a stream cipher:

```math
K \,\|\, v = \mathrm{Argon2id}_{1\,\text{GiB},\,2\text{ passes}}\big(\mathrm{Balloon}_{16\,\text{MiB},\,2\text{ rounds}}(\text{passphrase}, \text{salt})\big), \qquad \text{key file} = \mathrm{ChaCha20}_K(\text{private key})
```

The 16-byte check value v tells a right passphrase from a wrong one before decrypting.

**Cost per guess.** Each guess needs about 1 GiB of memory for several seconds, so parallel hardware is bound by
memory, not by logic gates. A generated passphrase (`--gen-passphrase`, 7 words from a 7,776-word list) has:

```math
H = 7 \log_2 7776 \approx 90.5 \text{ bits}, \qquad \mathbb{E}[\text{guesses}] \approx 2^{89.5}
```

The expected cost is 2^89.5 guesses, each costing a gigabyte for seconds.

**Cylinder.** [code-cylinder.md](code-cylinder.md) also recommends keeping private keys on an encrypted drive
(LUKS2 with Argon2id) held in physical custody: a second lock on top of the first.

**Against degradation:** this is the weakest layer under D4. With a practical NP solver an attacker skips the
passphrase and searches the 256-bit ChaCha20 key directly, checking one block against known bytes. It is labelled
computational only and is never counted towards the P = NP claim. Its job is to make theft not worth it for anyone
short of a state.

## 9. Degradation scenarios

Through tiers D1 to D3, at least one layer on each path keeps its full strength or loses at most half its exponent;
only D4 removes every computational layer at once.

| Layer | D1: better attacks | D2: quantum | D3: one family collapses | D4: P = NP |
| --- | --- | --- | --- | --- |
| McEliece 8192128 | Structural attacks since 2026: estimates from about 2^90 to well above 2^130 (heuristic, disputed, none run at full size) | Square-root speedup at best | Survives a lattice collapse | Falls |
| FrodoKEM-1344 | Gradual loss | Square-root speedup at best | Survives a structured-lattice collapse | Falls |
| ML-KEM-1024 | Gradual loss | Square-root speedup at best | Falls if structured lattices fall | Falls |
| Combiner (SHAKE256) | Holds while any one KEM holds | About 128 bits | Holds while any one KEM holds | Falls |
| ChaCha20 + MAC | About 256-bit key | About 128 bits | Unaffected | Key found directly |
| SLH-DSA signatures | Hash-only assumptions | About 128 bits | Unaffected | Forgeable |
| Key lifecycle | Cost × number of packages | Cost × number of packages | Cost × number of packages | Still per key, at polynomial cost |
| Passphrase lock | About 2^89.5 memory-hard guesses | Grover helps little (memory-bound) | Unaffected | Bypassed |
| PNP Native (for comparison) | Unaffected | Unaffected | Unaffected | Unaffected |

**Reading the table.** Under D2, the realistic near-term threat, every layer keeps at least about 128 bits of
security. Under D3 the combiner keeps the package key secret as long as one KEM family survives. Under D4 Remote
offers no dependable guarantee, which is why it is labelled computational and why Native exists.

## 10. Limits

Remote raises the price of decryption; it does not make decryption impossible. Its limits:

- **P = NP, practically (D4).** A private key is a witness for its public key that can be checked quickly, so
  finding it is an NP search problem. Worst-case reductions don't help, because the problems they reduce to are
  themselves in NP. If solving costs about c·n^k, the only lever left is instance size n, which is why Remote picks
  the largest parameter sets.
- **Harvest now, decrypt later.** An adversary can keep a package forever. Remote's security has to last as long
  as the secret matters, which no computational scheme can promise.
- **Trust.** A `.pub` file trusted without comparing its fingerprint defeats every layer above.
- **Key destruction on flash.** Slots are overwritten in place. On SSDs and copy-on-write filesystems an old copy
  may survive in blocks the drive hides. Spinning disks are preferred for key storage.
- **Copies.** A private bundle copied before its slots are destroyed keeps those keys alive in the copy. Drop keys
  are destroyed only on the computer that made them.
- **Endpoints.** Every computer involved is assumed to behave honestly while pnp runs
  ([threat-model.md](threat-model.md)).
- **Implementation.** pnp's own C implementations match OpenSSL 3.5 and liboqs 0.16 byte for byte on test vectors.
  An independent audit and constant-time checks for the KEMs are still on the TODO list.

Where these limits matter, the answer is PNP Native: exchange a one-time pad in person, and no ciphertext depends on
any hard problem.

## References

Full entries are in [research.md](research.md), with what pnp took from each and which details are still to be
checked against the source.

1. M. R. Albrecht, D. J. Bernstein, T. Chou et al., "Classic McEliece: conservative code-based cryptography", NIST
   PQC round 4 submission, 2022. [classic.mceliece.org](https://classic.mceliece.org)
2. E. Alkim, J. W. Bos, L. Ducas et al., "FrodoKEM: Learning With Errors Key Encapsulation", preliminary
   standardization proposal, 2023. [frodokem.org](https://frodokem.org)
3. E. R. Berlekamp, R. J. McEliece, H. C. A. van Tilborg, "On the inherent intractability of certain coding
   problems", IEEE Transactions on Information Theory 24(3), pp. 384-386, 1978.
   [doi:10.1109/TIT.1978.1055873](https://doi.org/10.1109/TIT.1978.1055873)
4. J.-C. Faugère, V. Gauthier-Umaña, A. Otmani, L. Perret, J.-P. Tillich, "A distinguisher for high rate McEliece
   cryptosystems", IEEE Information Theory Workshop, pp. 282-286, 2011; journal version IEEE Transactions on
   Information Theory 59(10), pp. 6830-6844, 2013.
   [doi:10.1109/TIT.2013.2272036](https://doi.org/10.1109/TIT.2013.2272036)
5. F. Giacon, F. Heuer, B. Poettering, "KEM combiners", PKC 2018, LNCS 10769, pp. 190-218.
   [doi:10.1007/978-3-319-76578-5_7](https://doi.org/10.1007/978-3-319-76578-5_7)
6. L. K. Grover, "A fast quantum mechanical algorithm for database search", STOC 1996, pp. 212-219.
   [doi:10.1145/237814.237866](https://doi.org/10.1145/237814.237866)
7. NIST, "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions", FIPS 202, August 2015.
   [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202)
8. NIST, "Module-Lattice-Based Key-Encapsulation Mechanism Standard", FIPS 203, August 2024.
   [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203)
9. NIST, "Stateless Hash-Based Digital Signature Standard", FIPS 205, August 2024.
   [doi:10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205)
10. Open Quantum Safe, liboqs 0.16.0. [github.com/open-quantum-safe/liboqs](https://github.com/open-quantum-safe/liboqs)
11. E. Prange, "The use of information sets in decoding cyclic codes", IRE Transactions on Information Theory 8(5),
    pp. 5-9, 1962. [doi:10.1109/TIT.1962.1057777](https://doi.org/10.1109/TIT.1962.1057777)
12. P. W. Shor, "Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer",
    SIAM Journal on Computing 26(5), pp. 1484-1509, 1997.
    [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172)
