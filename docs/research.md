# Research pnp relies on

Every paper and standard that pnp's design or code relies on, with what was taken from it and where it is used.
An auditor checking a claim in the code can start here. When a new source is used, it's added here in the same
change that uses it.

Each entry has a full citation, a link to an open copy where one exists, what pnp took from it (definitions,
theorems, constants, algorithms), and the files that depend on it.

## Papers

### Shannon 1949: perfect secrecy

C. E. Shannon, "Communication Theory of Secrecy Systems", *Bell System Technical Journal* 28(4), pp. 656-715,
1949.

- **Used:** the one-time pad's information-theoretic secrecy, and its conditions (a truly random pad, as long as
  the message, used once, kept secret). These are the four conditions in README "What the guarantee rests on".
- **Where:** the whole design: README "What the guarantee rests on", docs/threat-model.md.

### Wegman and Carter 1981: one-time MAC

M. N. Wegman, J. L. Carter, "New hash functions and their use in authentication and set equality", *Journal of
Computer and System Sciences* 22(3), pp. 265-279, 1981.

- **Used:** authentication by a universal hash plus a one-time pad on the tag, which is information-theoretically
  secure.
- **Where:** src/mac.c, docs/format.md "The integrity check", docs/threat-model.md; pairs' seals and group
  messages (src/gmsg.c), which use the same MAC with keys from a shared pool.
- **Decoy keys** (docs/hidden.md, src/main.c pnp_decoy): a decoy is the same MAC with a fresh key over an innocent
  file, its stored tag XOR the decoy's tag taken as the tag pad. That a decoy is distributed like a real key rests on
  the construction's one-time parts (s, the tag pad, the pad) being uniform and used once, not on any change to the
  MAC; the argument is in docs/hidden.md.
- **Secondary source for the bound:** MIT 6.1600 (Foundations of Computer Security), Fall 2022, lecture 4 notes,
  "Message Authentication Codes" (course notes, which say they may contain errors). Read 2026-12-02. Used: the
  Carter-Wegman polynomial MAC (the message's blocks as the coefficients of a polynomial over a prime field,
  evaluated at a secret point, plus a mask) and its forging bound: two different messages of at most l blocks agree
  at a random point with probability at most l/p, since their difference is a nonzero polynomial of degree at most
  l with at most l roots. The notes mask the tag with a PRF of a nonce; pnp masks it with one-time pad bytes (s), so
  no computational assumption enters, and counts the length block too, which gives its (L+1)/(2^127 − 1).
- **Still to pin:** a primary, citable source (paper and theorem) for the polynomial-evaluation bound, beside the
  course notes above.

### Carter and Wegman 1979: universal hashing

J. L. Carter, M. N. Wegman, "Universal classes of hash functions", *Journal of Computer and System Sciences*
18(2), pp. 143-154, 1979.

- **Used:** the definition of universal hash families, which the ε-ASU₂ definition in Amiri et al. builds on.
- **Where:** docs/group.md, src/uss.c (the hash family's definition).

### Bierbrauer, Johansson, Kabatianskii and Smeets 1994: compact ε-ASU₂ families

J. Bierbrauer, T. Johansson, G. Kabatianskii, B. Smeets, "On families of hash functions via geometric codes and
concatenation", *Advances in Cryptology: CRYPTO '93*, LNCS 773, Springer, pp. 331-342, 1994.

- **Used:** cited by Amiri et al. (Proposition 1) for the key size of an ε-ASU₂ family. pnp doesn't use their
  construction. It uses its own two-stage family instead (docs/group.md "How it works").
- **Where:** docs/group.md (background only).

### Stinson 1994: composing universal hash families

D. R. Stinson, "Universal hashing and authentication codes", *Designs, Codes and Cryptography* 4(4),
pp. 369-380, 1994.

- **Used:** the composition result: an ε₁-almost-universal family followed by an ε₂-almost-strongly-universal
  family is (ε₁ + ε₂)-ASU₂. It gives pnp's signature hash ε = L/p + 1/4.
- **Where:** src/uss.c (top comment), docs/group.md "How it works".

### Chaum and Roijakkers 1990: unconditionally secure signatures

D. Chaum, S. Roijakkers, "Unconditionally-secure digital signatures", *Advances in Cryptology: CRYPTO '90*,
LNCS 537, Springer, pp. 206-214, 1991.

- **Used:** background only (the first USS scheme). Not implemented.
- **Where:** docs/group.md (background only).

### Hanaoka, Shikata, Zheng and Imai 2000: USS with a trusted authority

G. Hanaoka, J. Shikata, Y. Zheng, H. Imai, "Unconditionally secure digital signature schemes admitting
transferability", *Advances in Cryptology: ASIACRYPT 2000*, LNCS 1976, Springer, pp. 130-142, 2000.

- **Used:** the alternative that was considered and rejected, because it needs a trusted authority that knows
  everyone's keys.
- **Where:** docs/group.md (background: the alternative not taken).

### Amiri, Abidin, Wallden and Andersson 2018: USS from universal hashing

R. Amiri, A. Abidin, P. Wallden, E. Andersson, "Efficient unconditionally secure signatures using universal
hashing", *Applied Cryptography and Network Security (ACNS 2018)*, LNCS 10892, Springer, pp. 143-162, 2018.
doi:10.1007/978-3-319-93387-0_8. Open copy:
https://www.esat.kuleuven.be/cosic/publications/article-2892.pdf

- **Used:**
  - Definitions 1-9: the USS scheme, verification levels, the ε-ASU₂ family, majority-vote disputes, forging,
    non-transferability and repudiation.
  - Section 3: the protocol. The signer makes N²k functions. Each recipient splits its Nk at random into N sets
    of k and passes one set to each other recipient. The acceptance test is test (1) and rule (2), with
    δ_l = 1/2 + (l+1)·d_R and d_R = (ω−1)/N.
  - Theorems 1-3: the forging, non-transferability and repudiation bounds behind pnp's parameter table.
  - Section 5.1: the extended protocol, one distribution per message.
  - The honest-majority condition ω < (N+1)/2.
  - Section 5.2's example (51 people, k = 1700 at 10^−10), used as a sanity check on pnp's numbers.
- **Changed by pnp:**
  - The hash family: 2-bit tags with ε = 1/4 + L/p, instead of the paper's ε = 2/|T|.
  - The "≈" in Theorems 1-3 is replaced by the rigorous union bound 1−(1−p)^n ≤ np.
- **Where:** src/uss.c (scheme, levels, parameter calculator), src/meeting.c (distribution), tests/uss_vectors.py and
  tests/test_uss.c (the parameter table), docs/group.md.

### Davis 2001: sign-and-encrypt done wrong

D. Davis, "Defective Sign & Encrypt in S/MIME, PKCS#7, MOSS, PEM, PGP, and XML", *Proceedings of the 2001 USENIX
Annual Technical Conference*, pp. 65-78, 2001. Open copy:
https://www.usenix.org/legacy/events/usenix01/full_papers/davis/davis_html/index.html

- **Used:**
  - §1.1, surreptitious forwarding: after sign-then-encrypt, the recipient can re-encrypt the signed message to a
    third party, who will assume it was sent to them directly.
  - §1.2, "Don't Sign Ciphertexts": the case against encrypt-then-sign.
  - §3.2, the naming repairs: sign the recipient's name along with the message (§3.2, on I'Anson's X.509 repair),
    and put the sender's name inside the encryption (eqn 19).
  - pnp's message frame puts both names inside both layers and signs before encrypting.
- **Changed by pnp:**
  - The paper is about public-key mail. In pnp, the encryption is an OTP with pairwise pools, and the signature is
    the group scheme.
  - Encrypt-then-sign is worse with an OTP than in the paper's setting: a recipient can make up a pad that opens a
    ciphertext to any text at all.
- **Checked:** §§1-4.3 were read verbatim. §5 ("Repair Options") hasn't been read in full yet (still to pin), so
  nothing here relies on it.
- **Where:** src/gmsg.c (the frame: names inside the signature and the encryption), docs/group.md. Also PNP
  Remote's drop packages (src/remote.c, docs/remote.md): the sender's identity goes inside the encryption (eqn 19),
  and the signature covers the package header (the recipient's bundle ID, key number and ciphertexts), the
  public-key counterpart of signing the recipient's name (§3.2), so surreptitious forwarding (§1.1) breaks the
  signature.

### Boneh, Corrigan-Gibbs and Schechter 2016: Balloon hashing

D. Boneh, H. Corrigan-Gibbs, S. Schechter, "Balloon Hashing: A Memory-Hard Function Providing Provable Protection
Against Sequential Attacks", *Advances in Cryptology: ASIACRYPT 2016*, LNCS 10031, Springer, pp. 220-248, 2016.
Open copy: https://eprint.iacr.org/2016/027

- **Used:** Algorithm 1 (Balloon), with delta = 3, over BLAKE2b-512.
- **Where:** src/kdf.c, docs/format.md "Protected keys", tests/test_kdf.c, tests/kdf_vectors.py.
- **Computationally secure only.** It isn't part of the P = NP claim.

## Standards and advisories

- **NIST SP 800-90B:** M. S. Turan, E. Barker, J. Kelsey, K. A. McKay, M. L. Baish, M. Boyle, "Recommendation for
  the Entropy Sources Used for Random Bit Generation", NIST SP 800-90B, January 2018.
  doi:10.6028/NIST.SP.800-90B.
  - Used: the repetition-count and adaptive-proportion tests (4.4), the start-up test (4.3), the cutoff formulas,
    and the entropy assessment tool.
  - Where: src/rng.h, src/rng.c, docs/entropy.md, tests/entropy/.
- **RFC 7693:** M-J. Saarinen, J-P. Aumasson, "The BLAKE2 Cryptographic Hash and Message Authentication Code
  (MAC)", 2015.
  - Used: BLAKE2b and its test vectors; since 0.1.1-alpha.15 also its keyed mode (section 2.5: the key length in
    the parameter block, the key zero-padded to one block and hashed first; section 3.3's reference code), for PNP
    Remote's outer layer (combiner, keystream, tags).
  - pnp's changes: the outer keystream compresses the key block once and copies that state for each 64-byte block,
    which gives the same output as the keyed hash of each block's 9-byte message (checked against hashlib).
  - Where: src/blake2b.c, src/rlayer.c, tests/test_kdf.c, tests/test_pq.c (test_layers), tests/remote_vectors.py.
- **RFC 8439:** Y. Nir, A. Langley, "ChaCha20 and Poly1305 for IETF Protocols", 2018.
  - Used: ChaCha20, sections 2.3-2.4.
  - Where: src/chacha20.c, docs/format.md.
- **RFC 9106:** A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, "Argon2 Memory-Hard Function for Password
  Hashing and Proof-of-Work Applications", 2021.
  - Used: Argon2id version 0x13 and its test vectors.
  - Where: src/kdf.c, tests/test_kdf.c.
- **AMD-SB-7055:** AMD security bulletin on RDSEED returning 0 as valid in its 16- and 32-bit forms on some Zen 5
  CPUs.
  - Used: pnp uses only the native-width form.
  - Where: src/rng.c.

## PNP Remote (computationally secure only; docs/remote.md)

These are the sources of PNP Remote's building blocks. pnp's code for each is its own (C, libc only), checked byte
for byte against independent implementations on the vectors in tests/test_pq.c. Where an entry says the document
itself hasn't been re-read, the parameters were written from knowledge of it and confirmed only by those matches;
re-reading each against the code is listed in TODO.md.

- **FIPS 202:** NIST, "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions", FIPS PUB 202,
  August 2015. doi:10.6028/NIST.FIPS.202.
  - Used: Keccak-f[1600] (theta, rho, pi, chi, iota), its 24 round constants and rho offsets; pad10*1 with the
    domain bytes 0x06 (SHA3) and 0x1F (SHAKE); rates 168 (SHAKE128), 136 (SHAKE256, SHA3-256), 72 (SHA3-512).
  - Checked: Python's hashlib on 52 vectors (every length around the rate boundaries, tests/pq_vectors.py) and
    SHA3-256("abc"). The document read 2026-12-02: the domain bytes, the rates and the security strengths of
    Table 4 (SHAKE256 with a d-bit output: min(d/2, 256) bits against collisions, min(d, 256) against
    preimages) agree with the above; keccak.c not yet compared with it line by line (TODO.md).
  - Where: src/keccak.c, and everything below. docs/remote-design.md: the combiner and fingerprint formulas, and
    about 2^128 quantum work against a 256-bit SHAKE256 output (from Grover, below).
- **FIPS 205:** NIST, "Stateless Hash-Based Digital Signature Standard", FIPS PUB 205, August 2024.
  doi:10.6028/NIST.FIPS.205.
  - Used: SLH-DSA-SHAKE-256s (n = 32, h = 64, d = 8, h' = 8, a = 14, k = 22, lg w = 4, m = 47; signature 29,792
    bytes, public key 64, private key 128); the ADRS layout (4.2); the SHAKE256 instantiation (11.1); algorithms
    4-20 and pure signing and verifying with M' = 0 || |ctx| || ctx || M (22, 24). Pre-hash SLH-DSA isn't used.
  - Checked: OpenSSL 3.5.5's public keys and deterministic signatures, byte for byte (3 keys, messages and
    contexts). The document read 2026-12-02: the parameters and sizes above (Table 2, which also gives security
    category 5), M' for pure signing and the SHAKE256 instantiation (11.1) agree; slhdsa.c not yet compared with
    it line by line (TODO.md).
  - Where: src/slhdsa.c (identities, bundle and package signatures), src/rsign.c (file and message signatures:
    pure signing with the context "PNP Remote signature v1" over a 150-byte header and SHA3-512 of the content; the
    context string separates them from bundle and package signatures, as the M' construction above makes it part
    of what is signed). docs/remote-design.md section 6: the hypertree, FORS and WOTS+ outline and the
    2^64-signature bound (from knowledge of the standard, still to pin), NIST category 5 (Table 2).
- **RFC 4880:** J. Callas, L. Donnerhacke, H. Finney, D. Shaw, R. Thayer, "OpenPGP Message Format", RFC 4880,
  November 2007. https://www.rfc-editor.org/rfc/rfc4880.
  - Used: the shape of the cleartext signature framework (section 7): the message as readable text between marker
    lines, lines starting with "-" dash-escaped as "- ", then the signature in an armored block; trailing
    whitespace not signed. From knowledge of the RFC, not re-read for this.
  - pnp's changes: its own marker lines, no "Hash:" header, no CRLF conversion (lines are joined with LF), trailing
    empty lines dropped too, base64 without OpenPGP's CRC-24 checksum (the signature itself catches any change),
    and readable lines (signer, fingerprint, date) that must match the signature block exactly.
  - Where: src/rsign.c (signed messages, public identities as text).
- **RFC 4648:** S. Josefsson, "The Base16, Base32, and Base64 Data Encodings", RFC 4648, October 2006.
  https://www.rfc-editor.org/rfc/rfc4648.
  - Used: base64 (section 4: the alphabet A-Z a-z 0-9 + /, "=" padding); pnp's decoder refuses non-canonical
    padding bits (section 3.5) so each text form has one spelling.
  - Where: src/rsign.c, and tui.c's clipboard copy.
- **xterm control sequences:** E. Moy, S. Gildea, T. Dickey, "XTerm Control Sequences", ctlseqs, OSC 52
  ("Manipulate Selection Data": ESC ] 52 ; c ; base64 BEL sets the clipboard). https://invisible-island.net/xterm/ctlseqs/ctlseqs.html.
  From knowledge of the document, not re-read for this. Where: src/tui.c (`c` on a signed message or identity).
- **FIPS 203:** NIST, "Module-Lattice-Based Key-Encapsulation Mechanism Standard", FIPS PUB 203, August 2024.
  doi:10.6028/NIST.FIPS.203.
  - Used: ML-KEM-1024 (n = 256, q = 3329, k = 4, eta1 = eta2 = 2, du = 11, dv = 5); zeta = 17 and the NTT
    (algorithms 9-12, 128^-1 = 3303); encoding, compression and sampling (5-8); K-PKE and the internal key
    generation, encapsulation and decapsulation (13-18) with G(d || k); the encapsulation and decapsulation key
    checks (7.2, 7.3).
  - Checked: liboqs 0.16.0 (keys, ciphertexts, shared secrets, implicit rejection) and OpenSSL 3.5.5 (keys from
    the same seed; its ciphertexts decapsulate). The document read 2026-12-02: ML-KEM-1024's parameters and sizes
    (encapsulation key 1,568, decapsulation key 3,168, ciphertext 1,568, shared secret 32 bytes), the input checks
    of 7.2 (the encapsulation key's modulus check) and 7.3 (the decapsulation key's hash check), both done in
    mlkem.c, and the zeta tables of Appendix A agree; mlkem.c not yet compared with it line by line (TODO.md).
  - Where: src/mlkem.c. docs/remote-design.md section 3.3: the module-LWE equation, the parameters above and NIST
    category 5.
- **FrodoKEM:** E. Alkim, J. W. Bos, L. Ducas, P. Longa, I. Mironov, M. Naehrig, V. Nikolaenko, C. Peikert,
  A. Raghunathan, D. Stebila, "FrodoKEM: Learning With Errors Key Encapsulation", preliminary standardization
  proposal, 2023. https://frodokem.org.
  - Used: FrodoKEM-1344-SHAKE, the salted variant, as implemented in liboqs (below). This 2023 proposal, which
    defines the salted variant, hasn't been read yet (still to pin).
  - Read instead (2026-12-02): E. Alkim et al., "FrodoKEM: Learning With Errors Key Encapsulation", algorithm
    specifications and supporting documentation, NIST PQC round 3 submission, March 25, 2020. It describes the
    earlier, unsalted FrodoKEM: for FrodoKEM-1344 the public key (21,520 bytes) and private key (43,088) agree with
    pnp's, the ciphertext doesn't (21,632 there; pnp's 21,696 adds the 64-byte salt). So it pins the parameters
    pnp shares with it (n = 1344, q = 2^16, the matrix A from SHAKE128, the error sampling), not the salted
    encapsulation pnp runs.
  - Where: src/frodo.c. docs/remote-design.md section 3.2: B = AS + E with n = 1344, q = 2^16, and NIST
    category 5 (from knowledge of the proposal, still to pin).
- **Classic McEliece:** M. R. Albrecht, D. J. Bernstein, T. Chou, C. Cid, J. Gilcher, T. Lange, V. Maram,
  I. von Maurich, R. Misoczki, R. Niederhagen, K. G. Paterson, E. Persichetti, C. Peters, P. Schwabe,
  N. Sendrier, J. Szefer, C. J. Tjhai, M. Tomlinson, W. Wang, "Classic McEliece: conservative code-based
  cryptography", NIST PQC round 4 submission, 2022. https://classic.mceliece.org.
  - Used: mceliece8192128 (the non-f variant), as implemented in PQClean's clean reference (below).
  - Read 2026-12-02: D. J. Bernstein et al., "Classic McEliece: conservative code-based cryptography: cryptosystem
    specification", 23 October 2022. Agrees with pnp: m = 13, n = 8192, t = 128, the field polynomial
    z^13 + z^4 + z^3 + z + 1 and F(y) = y^128 + y^7 + y^2 + y + 1; the public key mt * ceil(k/8) = 1,357,824 bytes and
    the ciphertext 208; H = SHAKE256 with a leading byte (0 or 1) and the seed expansion SHAKE256(64 || delta);
    for this parameter set no padding is needed, so its plain and "narrowly decoded" forms are the same. Differs: the
    specification's private key (14,120 bytes) stores Benes-network control bits for the support; pnp's (17,704)
    stores the support itself (2 bytes per element, 2n), a private layout only pnp reads, which changes no public
    key, ciphertext or shared secret (liboqs agrees on all three).
  - Where: src/mceliece.c. docs/remote-design.md section 3.1: n = 8192, k = 6528, t = 128, GF(2^13), the
    syndrome c = He^T, the 1,357,824-byte public key (from src/mceliece.h) and NIST category 5 (from knowledge of
    the submission, still to pin).
- **liboqs 0.16.0:** Open Quantum Safe, git 3ad27a39 (2026-11-24). https://github.com/open-quantum-safe/liboqs.
  Read line by line as the reference for two schemes, and the source of tests/oqs_vectors.h (tests/oqs_vectors.c
  feeds it fixed random bytes).
  - FrodoKEM (src/kem/frodokem/external: frodo/kem.c, frodo1344shake_params.h, noise.c, util.c,
    frodo_macrify_*.c): n = 1344, nbar = 8, log q = 16, B = 4; the CDF table {9142, 23462, 30338, 32361, 32725,
    32765, 32767}; seedA 16, s 32, seedSE 64, salt 64, H(pk) 32 bytes; domain bytes 0x5F and 0x96; row i of A =
    SHAKE128(LE16(i) || seedA); pack most significant bit first; S^T little-endian in the private key; key
    generation draws s || seedSE || z (112 bytes), encapsulation mu || salt (96); implicit rejection with s.
    pnp's changes: 16-bit packing only, no AES variant, no vectorisation.
  - Classic McEliece (PQClean mceliece8192128_clean: operations.c, gf.c, sk_gen.c, pk_gen.c, encrypt.c,
    decrypt.c, synd.c, bm.c, root.c, util.c; and the avx2 encrypt.c's gen_e): GF(2^13) modulo z^13 + z^4 + z^3 + z +
    1; GF(2^13)[y] modulo y^128 + y^7 + y^2 + y + 1; seed expansion SHAKE256(64 || delta) into s, 8,192 32-bit
    values, 128 16-bit values and the next delta; the minimal polynomial; the field ordering by sorting (value << 31
    | index), alpha_i = bitrev13(pi(i)); the parity-check matrix's bit layout and systematic form; FixedWeight with
    redraws; K = SHAKE256(b || e or s || C); decoding by the 2t syndrome over g^2, Berlekamp-Massey, roots, and the
    weight and syndrome check. pnp's changes: the private key stores the support instead of Benes control bits;
    at most 100 key generation attempts; a bitonic sorting network; its own Gaussian elimination (the result is
    unique).
  - Where: src/frodo.c, src/mceliece.c, tests/oqs_vectors.c, tests/oqs_vectors.h.
- **Drop keys: reusing an encapsulation key.** A drop bundle's key receives many packages (docs/remote.md). This
  rests on each KEM being IND-CCA2 secure, which is the security goal FIPS 203 states for ML-KEM and the Classic
  McEliece and FrodoKEM submissions claim for theirs (each through a Fujisaki-Okamoto-style transform with implicit
  rejection). From knowledge of those documents, not re-read for this (still to pin, with the re-reading listed in
  TODO.md). What pnp adds on top: a fresh encapsulation per package, so each package has its own ChaCha20 and MAC
  keys from the combiner; keys rotated per period and destroyed after it. Where: src/remote.c, src/rcli.c,
  docs/remote-design.md section 7.
  - The game itself, from Boyen, Mei and Waters 2005 (below), section 2.2 and appendix B: one key pair; the
    attacker asks for the decapsulation of any ciphertexts it likes, adaptively, before and after the challenge
    (any except the challenge ciphertext C* afterwards), and must tell C*'s session key from a random one. So
    packages that other senders send to the same key, even ones the attacker made and had decrypted, don't help it
    with the package it targets. The game has one challenge: that several packages to one key stay secret together
    follows by the usual hybrid argument, with an advantage growing at most in proportion to their number. That
    step is from knowledge (the multi-challenge setting of Bellare, Boldyreva and Micali, EUROCRYPT 2000, not read:
    still to pin).
- **Boyen, Mei and Waters 2005:** X. Boyen, Q. Mei, B. Waters, "Direct Chosen Ciphertext Security from
  Identity-Based Techniques", 12th ACM Conference on Computer and Communications Security (CCS 2005), Alexandria,
  VA, November 2005 (proceedings pages and DOI still to pin). Read 2026-12-02 in the updated version of 2006-06-07,
  IACR ePrint 2005/288.
  - Used: the IND-CCA2 game for encryption (section 2.1) and the KEM-CCA2 game (section 2.2, spelled out in
    appendix B), for what "IND-CCA2 secure" promises when a drop key is reused (above). Section 4.5's remark that a
    CCA2-secure KEM with a chosen-ciphertext-secure symmetric mode gives full encryption is stated there without
    proof; pnp doesn't cite it for its KEM + ChaCha20 + MAC construction.
  - Not used: the schemes themselves (Waters- and Boneh-Boyen-based encryption and KEM, Theorems 3.1 and 4.1,
    threshold decryption). They rest on the Decision Bilinear Diffie-Hellman assumption in pairing groups, which a
    quantum computer breaks (Shor, above), so they have no place in PNP Remote.
  - Where: docs/remote.md ("Drop keys, reused within a period").
- **RFC 7748:** A. Langley, M. Hamburg, S. Turner, "Elliptic Curves for Security", RFC 7748, IETF, January 2016.
  https://www.rfc-editor.org/rfc/rfc7748.
  - Used (Remote v2): X25519 (section 5): the scalar's clamping (clear bits 0-2 and 255, set bit 254), the u
    coordinate's top bit masked, the Montgomery ladder with conditional swaps, a24 = 121665, the result
    x2 * z2^(p-2); the base point u = 9; the all-zero output check (section 6.1) for low-order points.
  - Checked: the two vectors of section 5.2, the 1,000-iteration test, and section 6.1's two key pairs and shared
    secret, in tests/test_pq.c; and the `cryptography` package (below) on 8 random key pairs. The vectors were
    written from knowledge of the RFC; the second one of section 5.2 was copied wrongly at first and corrected from
    the `cryptography` package's output.
  - Read 2026-12-02: every vector tests/test_pq.c takes from the RFC (both of 5.2, the 1,000-iteration result, and
    6.1's Alice key pair, Bob's public key and the shared secret) is byte for byte the RFC's. Not used: 6.1's Bob
    private key (only Alice's side is computed) and the one-iteration result. c25519.c agrees with section 5: the
    clamping (k[0] &= 248, k[31] &= 127, k[31] |= 64), the u coordinate's top bit masked and non-canonical values
    taken mod p, a24 = 121665, the ladder with constant-time swaps. Not yet compared line by line (TODO.md).
  - pnp's changes: X25519 used as a KEM with a fresh ephemeral key per package, its two public keys put raw into
    the combiner (see X-Wing below); a bundle with any key set's X25519 key of low order is refused as a whole.
  - Where: src/c25519.c, src/remote.c (bundles, packages).
- **RFC 8032:** S. Josefsson, I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, IETF,
  January 2017. https://www.rfc-editor.org/rfc/rfc8032.
  - Used: Ed25519 (section 5.1): the curve -x^2 + y^2 = 1 + d x^2 y^2 with d = -121665/121666; sqrt(-1) =
    2^((p-1)/4); the base point (y = 4/5, x even); key generation from a 32-byte seed through SHA-512 and clamping
    (5.1.5); deterministic signing (5.1.6); decoding (5.1.3) with x = u v^3 (u v^7)^((p-5)/8); the extended
    coordinates and the addition formula of 5.1.4; L = 2^252 + 27742317777372353535851937790883648493. Pure Ed25519
    only (no Ed25519ph or Ed25519ctx).
  - Checked: section 7.1's tests 1 and 2 (keys and signatures) and the `cryptography` package on 6 random keys and
    messages, in tests/test_pq.c. Written from knowledge of the RFC.
  - Read 2026-12-02: tests 1 and 2 in tests/test_pq.c are byte for byte the RFC's; c25519.c's point decoding
    follows 5.1.3 (y >= p refused, x from u v^3 (u v^7)^((p-5)/8), the -u case times sqrt(-1), x = 0 with the sign
    bit set refused). The RFC allows checking [S]B = R + [k]A' instead of the cofactored equation (5.1.7 step 3) and
    notes that implementations choosing differently disagree on some signatures (8.8). pnp takes the cofactorless
    equation with the strict rules above, so it may refuse a signature a cofactored verifier accepts, never the
    reverse. Not yet compared line by line (TODO.md).
  - pnp's changes: strict verification (S < L, A and R canonical, A not of small order, the cofactorless equation
    compared by encoding), the rules surveyed by Chalkias, Garillot and Nikolaenko (below), so that a signature has
    one valid form; signing recomputes the public key from the seed instead of taking it from the caller.
  - Where: src/c25519.c; composite signatures in src/remote.c (rm_csign, rm_cverify).
- **FIPS 180-4:** NIST, "Secure Hash Standard (SHS)", FIPS PUB 180-4, August 2015. doi:10.6028/NIST.FIPS.180-4.
  - Used: SHA-512 (sections 4.1.3, 4.2.3: the 80 round constants, 5.1.2: padding with a 128-bit length, 5.3.5:
    the initial value, 6.4.2: the computation).
  - Checked: Python's hashlib on 13 lengths around the 128-byte block, whole and fed in pieces, and the "abc"
    example, in tests/test_pq.c. Written from knowledge of the standard.
  - Read 2026-12-02: sha512.c's initial value (5.3.5) and its 80 round constants (4.2.3) compared mechanically with
    the standard's tables: all 88 identical. The four functions of 4.1.3 (rotations 28/34/39, 14/18/41, 1/8 and
    shift 7, 19/61 and shift 6), Ch and Maj, and the padding of 5.1.2 (a 1 bit, zeros to 896 mod 1024, the 128-bit
    length) agree.
  - Where: src/sha512.c (Ed25519's hash; and since 0.1.1-alpha.14 the second half of every v2 fingerprint and of
    every composite signature's digests, src/remote.c).
- **TweetNaCl:** D. J. Bernstein, B. van Gastel, W. Janssen, T. Lange, P. Schwabe, S. Smetsers, "TweetNaCl: A crypto
  library in 100 tweets", version of 2014-09-17 (document ID c74b5bbf605ba02ad8d9e49f04aca9a2),
  https://tweetnacl.cr.yp.to/tweetnacl-20140917.pdf. Published in Progress in Cryptology - LATINCRYPT 2014, LNCS 8895,
  Springer 2015, pp. 64-83 (as cited by Schwabe et al. 2021, below; the DOI still to pin). Read 2026-12-02: section 5
  (the field and curve arithmetic) and the code listing.
  - Used (section 5 and the listing, checked against src/c25519.c): an element of F_(2^255 - 19) as 16 signed 64-bit
    limbs in radix 2^16; schoolbook multiplication reduced mod 2^256 - 38 (`t[i] += 38 * t[i + 16]`) and carried twice;
    packing to canonical bytes by three carries, then p subtracted twice (`m[0] = t[0] - 0xffed`), each result kept by a
    masked swap; inversion as exponentiation by 2^255 - 21 (loop from bit 253 down, skipping bits 4 and 2) and the
    square root's exponent 2^252 - 3 (loop from bit 250, skipping bit 1); the X25519 ladder's constant 121665 as
    {0xdb41, 1}; the constant-time swap (`c = ~(b - 1)`, XOR under the mask); Ed25519's scalar multiplication as 256
    steps of one addition and one doubling, both through the complete addition law in extended coordinates, between two
    masked swaps. All match. TweetNaCl stores d, 2d, sqrt(-1) and the base point's y as constants; pnp computes d, 2d
    and sqrt(-1) at start-up (-121665/121666, twice that, 2^((p - 1)/4)) and stores the base point's encoding: all four
    agree with TweetNaCl's values (checked with Python integers).
  - pnp's changes: the carry. TweetNaCl's published car25519 adds 2^16 to each limb, shifts right by 16 and subtracts 1
    from the next limb, which brings every limb into [0, 2^16) but right-shifts negative numbers (implementation-defined
    in C) and left-shifts a negative carry (c << 16, undefined; Schwabe et al. 2021 credit Wu and Donenfeld with
    pointing this out). pnp divides exactly by 2^16 (a floor division written out), keeps the low 16 bits and folds the
    top carry as 38c: the same integer function as the corrected car25519 that Schwabe et al. verified (o[i] &= 0xffff),
    checked to agree on 2,000,000 random inputs with limbs up to 2^40 in size. Scalars mod L a bit at a time with a
    masked subtraction instead of TweetNaCl's radix-2^8 modL. Point decoding stricter than TweetNaCl's unpackneg, which
    accepts y >= p and doesn't check the signature's scalar against L: pnp refuses non-canonical encodings, S >= L and
    small-order keys (RFC 8032 and Chalkias et al., below). Its own code throughout.
  - Not used: the rest of the library (Salsa20, Poly1305, secretbox), and section 6 (bounds and uninitialised-data
    checks through C++ overloading, with ctgrind for constant-time data flow), which is about TweetNaCl's own code.
  - Where: src/c25519.c. The bounds behind three carries before packing: Schwabe et al. 2021 (below) for the X25519
    path; the Ed25519 paths rest on the code's comments.
- **Schoolderman et al. 2021:** M. Schoolderman, J. Moerman, S. Smetsers, M. van Eekelen, "Efficient Verification of
  Optimized Code: Correct High-speed X25519", arXiv:2012.09919v2 (29 March 2021), https://arxiv.org/abs/2012.09919;
  code and proofs at https://doi.org/10.5281/zenodo.4640377. Where it was published isn't in the PDF (still to pin).
  Read in full 2026-12-02. It verifies (Why3) an X25519 for 8-bit AVR microcontrollers, not TweetNaCl, and not pnp's
  code.
  - Used: section 5.1. The ladder computes [s]P by Montgomery's formulas exactly only if s is even (otherwise a final
    swap is still owed) and has bit 254 set (otherwise the ladder doubles the point at infinity); X25519's clamping,
    s in {2^254 + 8k : 0 <= k < 2^251}, gives both. pnp's pnp_x25519 clamps the same way (bits 0-2 cleared, bit 255
    cleared, bit 254 set) and runs its ladder from bit 254 down, so both conditions hold for every input. Section 5.2's
    specification: the u-coordinate's top bit masked (RFC 7748), and a zero output when [s]P is the point at infinity,
    indistinguishable from x = 0; pnp refuses an all-zero shared secret, as RFC 7748 section 6.1 allows.
  - Not used: the AVR model and assembly proofs (sections 4 and 6); section 6's finding that one subtraction of p
    suffices in that library's freeze applies to its reduction, not to pnp's packing, which still subtracts p twice.
  - Where: src/c25519.c (pnp_x25519). Its reference [32] (which misspells two authors) is Schwabe et al. 2021, below.
- **Schwabe et al. 2021:** P. Schwabe, B. Viguier, T. Weerwag, F. Wiedijk, "A Coq proof of the correctness of X25519 in
  TweetNaCl", IEEE Computer Security Foundations Symposium (CSF) 2021 (pages and DOI not in the PDF: still to pin); IACR
  ePrint 2021/428, https://eprint.iacr.org/2021/428; proofs at https://doi.org/10.5281/zenodo.4439686. Read in full
  2026-12-02. A Coq/VST proof that TweetNaCl's crypto_scalarmult (slightly modified, appendix A) computes RFC 7748's
  X25519 without undefined behaviour, and that X25519 computes the x-coordinate of n P on Curve25519 over F_(p^2)
  (Theorem 5.20, for every u-coordinate, curve or twist).
  - Used: appendix A's verified code, compared with src/c25519.c: unpack (top bit masked), the multiplication
    (schoolbook, 38 t[i + 16], two carries), the masked swap, packing (three carries, p subtracted twice), the inversion
    loop, clamping and a ladder from bit 254 down all match pnp's; the carry matches the verified one, not TweetNaCl's
    published one (TweetNaCl, above). Lemma 4.2: with every input limb strictly between -2^26 and 2^26, the
    multiplication's output limbs lie in [-38, 2^16 + 38]. pnp's fe_mul computes the same integer function as the
    verified M and its comment asks for limbs below 2^18, inside that range; X25519 packs only fe_mul's outputs, the
    inputs the proof covers.
  - Not covered for pnp: the proof is about TweetNaCl's code compiled by CompCert, not pnp's, which has its own ladder
    (one swap per bit with a carried swap flag, as RFC 7748 writes it, where the verified code swaps twice) and its own
    instruction order; the agreement is by comparison, not by proof. Nor does it cover Ed25519 (the paper says so in its
    conclusion): pt_decode packs sums and differences of fe_mul outputs (y^2 - 1, v x^2 + u), whose bounds are argued
    only in c25519.c's comments.
  - Where: src/c25519.c (fe_carry, fe_mul, fe_pack, pnp_x25519).
- **X-Wing:** M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner, B. Westerbaan, "X-Wing: The
  Hybrid KEM You've Been Looking For", IACR Communications in Cryptology, vol. 1, no. 1, 22 pages, 2024.
  doi:10.62056/a3qj89n4e. Open copy: https://eprint.iacr.org/2024/039.
  - Read 2026-12-02. Used: section 2's reasons for putting X25519's two public keys into the key derivation: the
    recipient's key "as a measure of security against multi-target attacks", and the ciphertext (the ephemeral key)
    because "X25519, if seen as a KEM, is not ciphertext second preimage resistant", so it can't be left out. X-Wing's
    key is SHA3-256("\.//^\" || ss_ML-KEM || ss_X25519 || ct_X25519 || pk_X25519); the ML-KEM ciphertext is left out
    because ML-KEM is ciphertext second-preimage resistant (C2PRI, Definition 7: hard to find another ciphertext
    that decapsulates to the same key even with the private key; Theorem 3 bounds it by (q_G + q_J + 2)/2^256 for
    ML-KEM-768 in the random-oracle model). Theorem 1 (random-oracle model): IND-CCA from strong Diffie-Hellman in
    X25519 plus C2PRI of the KEM; Theorem 2 (standard model, following GHP18's Theorem 1): IND-CCA from the KEM's
    IND-CCA security with SHA3-256 a PRF keyed on the KEM's secret. Section 7.2 adds that FO-transform KEMs with
    explicit rejection and independent random oracles are also C2PRI.
  - Compared with pnp's combiners (src/rlayer.c): both are the generic GHP18 kind, not X-Wing's shortcut. Every
    ciphertext goes in (the whole clear header), so neither relies on any KEM being C2PRI; that matters because
    FrodoKEM and Classic McEliece use implicit rejection, which the paper's closing remark doesn't cover, and only
    ML-KEM-768, not ML-KEM-1024, is proved C2PRI there. The outer combiner includes X25519's ephemeral key (in the
    header) and the recipient's X25519 key, the two inputs X-Wing says X25519 needs. X-Wing's theorems don't
    carry over as they stand: pnp pairs X25519 with McEliece, not ML-KEM; the inner layer has no Diffie-Hellman
    part; and the hashes are SHAKE256 and BLAKE2b (then keyed BLAKE2b per key), not SHA3-256. pnp's argument rests
    on GHP18 (above); X-Wing only confirms what the X25519 half must include.
  - Where: src/rlayer.c (rl_combine_outer), docs/remote-format.md.
- **Chalkias, Garillot, Nikolaenko 2020:** K. Chalkias, F. Garillot, V. Nikolaenko, "Taming the many EdDSAs", Security
  Standardisation Research (SSR) 2020, LNCS 12529 (pages and DOI not in the PDF: still to pin); IACR ePrint 2020/1244,
  https://eprint.iacr.org/2020/1244, version with changes up to 2021-12-02 (its appendix D). Read in full 2026-12-02.
  - Used: section 3.1, Algorithm 2 (single verification): reject S outside {0, ..., L - 1} (strong unforgeability,
    SUF-CMA), reject a public key A of small order (strongly binding signatures, SBS: Theorem 1, in the random-oracle
    model; small-order R needn't be rejected for this), reject non-canonical A and R, reduce SHA-512(R || A || M) mod L
    before multiplying (a must for a cofactorless verifier, or verifiers disagree on keys of mixed order), then the
    cofactored equation 8(S B) - 8R - 8(h A) = 0. Section 3's Table 1 / appendix B: the 8 small-order points and their 6
    non-canonical encodings, including (-0, 1) and (-0, 2^255 - 20) with the sign bit set on x = 0. Section 5: the
    twelve edge-case vectors (appendix C) and appendix A's vector, a small-order key whose one signature verifies for
    "Send 100 USD to Alice" and "Send 100000 USD to Alice".
  - Checked against pnp_ed25519_verify on 2026-12-02 (a scratch harness linking src/c25519.c and src/sha512.c, nothing
    added to the tests): pnp rejects vectors 0, 1 and 4-11 and accepts 2 and 3, and rejects both messages of appendix A.
    That is the paper's Algorithm 2 row in Table 5 except vectors 4 and 5, which only a cofactored verifier accepts: pnp
    gives SUF-CMA and SBS in the paper's terms, with the cofactorless equation. The same vectors through the
    `cryptography` package 3.4.8 (OpenSSL 1.1.1n) gave the paper's PyCA row exactly (0-3 and 11 accepted), and it
    accepted both messages of appendix A, which confirms the vectors were copied correctly. Vector 7's signature is
    printed with 129 hex digits (one too many); it was tested with the last digit dropped, and any 64-byte reading of it
    has S >= L, which pnp refuses before anything else.
  - pnp's changes: the cofactorless equation instead of Algorithm 2's cofactored one (as RFC 8032 permits; Ed25519 as
    pnp uses it has no batch verification, the paper's main reason for cofactored), so a signature with a mixed-order R
    or A may be refused where Algorithm 2 accepts it, never the reverse (the paper's footnote 1). Small-order keys
    detected by checking [8]A against the identity rather than a list of encodings; non-canonical encodings refused in
    decoding, x = 0 with the sign bit set included.
  - Not used: batch verification (section 3.2), the speed-ups of section 4, the security proofs of section 6 beyond
    Theorem 1.
  - Where: src/c25519.c (pt_decode, pnp_ed25519_verify).
- **The `cryptography` package** (Python Cryptographic Authority), version 3.4.8 on the development machine, over
  OpenSSL: the source of the X25519 and Ed25519 vectors in tests/c25519_vectors.h (tests/c25519_vectors.py, with
  hashlib for SHA-512, and for the fingerprint and composite-digest vectors).
- **RFC 10073 (composite ML-DSA):** M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer, "Composite
  Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure", RFC 10073,
  IETF, November 2026 (published from draft-ietf-lamps-pq-composite-sigs-19).
  https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/. Read on 2026-12-01: sections 1.3, 2.1, 2.2,
  3.2, 3.3, 4 and 6 of the datatracker text (not the whole document).
  - Used: the shape of the composite message, M' = Prefix || Label || len(ctx) || ctx || PH(M) with len(ctx) one
    byte and ctx at most 255 bytes, which both component algorithms sign (section 2.1, signing step 4); the
    security statement that a composite is EUF-CMA "if at least one of its component algorithms is EUF-CMA secure
    and the pre-hashed message representative PH is collision resistant" (section 1.3); and the choice of SHA-512
    as PH for the Ed25519 composites (section 6), matching RFC 8032.
  - pnp's changes: its own prefix ("PNP composite v2") and no separate label; PH(m) is two digests, SHA3-512(m) ||
    SHA-512(m), so that the collision-resistance condition above holds while either hash family does (the
    combiners below), where the RFC uses one hash per composite; the SLH-DSA half signs SHA3-512(m) alone, since
    SLH-DSA-SHAKE is built from SHAKE256 anyway. Before 0.1.1-alpha.14 both halves signed SHA3-512(m) alone.
  - Where: src/remote.c (rm_dg, ed_message, rm_csign, rm_cverify), src/rsign.c, tests/test_pq.c (test_composite).

### Hash combiners

Used for Remote v2's fingerprints and composite digests (0.1.1-alpha.14): two hashes side by side, so that a
weakness in one family (SHA-3 or SHA-2) isn't enough.

- **Fischlin, Lehmann and Pietrzak 2008:** M. Fischlin, A. Lehmann, K. Pietrzak, "Robust Multi-Property Combiners
  for Hash Functions Revisited", Automata, Languages and Programming (ICALP 2008), Part II, LNCS 5126, pp. 655-666,
  Springer, 2008. doi:10.1007/978-3-540-70583-3_53. Read: the authors' version,
  https://ir.cwi.nl/pub/13783/13783A.pdf, abstract and section 1; the published pages 655-656 (Springer's preview,
  2026-12-02), whose abstract and section 1 say the same, including the passage quoted below.
  The full version: "Robust Multi-Property Combiners for Hash Functions", Journal of Cryptology 27(3), 2014
  (DOI 10.1007/s00145-013-9148-7 from a search result; pages still to pin), IACR ePrint 2016/723 (abstract page
  read, not the paper).
  - Used: the concatenation combiner C(M) = H0(M) || H1(M) "preserves the property of being collision-resistant
    (CR) and target collision-resistant (TCR), because a collision M != M' for the combiner is always also a
    collision for both components" (section 1), and also preserves the MAC property, but not pseudorandomness
    (the XOR combiner does that, and doesn't preserve CR). pnp needs only collision resistance (and second
    preimages, which the same argument covers: a second preimage for C is one for both components) from it.
  - pnp's changes: none to the combiner; the fingerprint truncates each half to 256 bits, so a broken hash leaves
    the other's 256-bit half, not a 512-bit one.
  - Where: src/remote.c (rm_fingerprint2, rm_dg).
- **Pietrzak 2008:** K. Pietrzak, "Compression from Collisions, or why CRHF Combiners have a Long Output", CRYPTO
  2008 (LNCS volume, pages and DOI still to pin). Read: the authors' version, https://ir.cwi.nl/pub/13776/13776A.pdf,
  abstract and section 1.
  - Used: that a robust black-box combiner for collision resistance can't have an output much shorter than the
    concatenation's: for two components of output length l, none with output 2l - omega(log l) exists (Theorem 1 as
    stated in section 1), answering the question of Boneh and Boyen (below) and extending Pietrzak (EUROCRYPT 2007,
    IACR ePrint 2006/348, abstract read). This is why pnp's fingerprint is 64 bytes rather than 32 with the two
    hashes mixed.
  - Where: the fingerprint's length (src/remote.h RM_FP_LEN, src/words.h).
- **Boneh and Boyen 2006:** D. Boneh, X. Boyen, "On the Impossibility of Efficiently Combining Collision Resistant
  Hash Functions", CRYPTO 2006, LNCS 4117, pp. 570-583, 2006 (DOI 10.1007/11818175_34, from the PDF's file name).
  Read: the published version, in full.
  - Used: concatenation H1(M) || H2(M) is a secure combiner because "any collision on H leads to a collision on
    both H1 and H2" (property (*), section 1; Definition 1 makes it exact, with advantage 1 for concatenation), and
    Theorem 1: a black-box combiner that calls each Hi at most once and outputs n < v1 + ... + vl bits can't be
    proven secure (relative to some H1..Hl the reduction succeeds with probability at most q^2 / 2^(v+1)). Combiners
    that call a hash more than once are left open there (section 4); Pietrzak 2008 (above) closes most of that gap.
  - pnp's changes: each half is truncated to 256 bits before concatenating (Theorem 1's case l = 1, also noted in
    its section 1.1 after Kelsey: truncating a collision-resistant hash need not keep it collision resistant, so the
    truncated halves are an assumption about SHAKE256 and SHA-512 themselves, as with any 256-bit hash).
  - Where: src/remote.c (rm_fingerprint2, rm_dg), the fingerprint's length.
- **Joux 2004:** A. Joux, "Multicollisions in Iterated Hash Functions. Application to Cascaded Constructions",
  CRYPTO 2004, LNCS 3152, pp. 306-316, 2004 (DOI 10.1007/978-3-540-28628-8_19, from the PDF's file name). Read: the
  published version, in full.
  - Used: the limit of concatenation. For an iterated F with an n_f-bit chaining value, 2^t-collisions cost about
    t * 2^(n_f/2) (section 3), so a collision on F || G costs about n_g * 2^(n_f/2) + 2^(n_g/2) for n_f <= n_g,
    and a preimage about n_g * 2^(n_f/2) + 2^(n_f) + 2^(n_g) (sections 4.1, 4.2), even when G is a random oracle:
    the pair is about as strong as its stronger half, not as strong as both together. Section 5: the attack needs
    collisions on the full internal state, so it doesn't apply to truncations of a hash with a large state.
  - pnp's reading: the concatenation is a hedge (one hash family broken still leaves the other), not extra
    strength, and pnp's text claims only the hedge. Both halves are truncations of large-state hashes (SHA-512's
    512-bit chaining value; SHAKE256's 512-bit capacity), so the multicollision step costs about 2^256 on either,
    no less than a birthday search on a 256-bit half. That the sponge's capacity plays the chaining value's part
    here is pnp's reasoning, not a claim of the paper (which treats Merkle-Damgard iteration).
  - Where: docs/remote.md (the SHAKE256 row's explanation), docs/remote-format.md (fingerprints).
- **OpenSSL 3.5.5** (27 January 2026), the system library on the development machine: the source of the SLH-DSA
  and ML-KEM vectors in tests/pq_vectors.h (tests/pq_vectors.py).

### Implementation independence (two layers, 0.1.1-alpha.15)

- **NSA, Commercial Solutions for Classified (CSfC).** Seen only as excerpts in web search results on 2026-12-01;
  nsa.gov refused automated fetches of the documents themselves (HTTP 403), so none was read in full: **still to
  pin**, with exact titles, versions and wording. What the excerpts said: the CSfC threat factsheet gives the reason
  for two layers as keeping an adversary from exploiting a single cryptographic implementation to compromise both
  layers; the Mobile Access Capability Package (May 2019) allows inner and outer components from the same
  manufacturer only where NSA has determined they meet its implementation independence criteria, and says the outer
  and inner endpoints must not use the same operating system; the CSfC Components List asks a manufacturer to show
  sufficient independence in the code base and cryptographic implementations of each layer; the Data-at-Rest
  Capability Package (v5.1.0, March 2026) names designs pairing an outer and an inner layer, for example SWFDE/FE
  (software full-disk encryption outside, file encryption inside).
  - Used: the reasoning only (layers should fail independently in code, not only in mathematics), for splitting
    Remote's KEMs into two layers on different primitives, running each in its own process, and the wording
    "CSfC-shaped, not CSfC-approved" for pnp's layers and for pnp + LUKS at rest. No CSfC requirement is claimed met.
  - Where: src/rlayer.c, docs/remote.md ("Two layers"), docs/threat-model.md (section 9).
- **liboqs 0.16.0** (Open Quantum Safe, https://github.com/open-quantum-safe/liboqs, tag 0.16.0) and **OpenSSL 3.5**
  (libcrypto): the second implementations the cross-check build compares with at run time. liboqs is built with
  only the KEMs pnp compares (tests/xcheck/liboqs.sh: the three, and since 0.1.1-alpha.17 sntrup761 for pnp's
  sntrup code); its `OQS_randombytes_custom_algorithm` hook hands it the random
  bytes pnp drew, as tests/oqs_vectors.c does. Classic McEliece private keys differ in layout (pnp keeps the support,
  liboqs control bits), so the cross-check regenerates liboqs's from the delta stored in pnp's key.
  - Where: src/xcheck.c, tests/xcheck/.

### Remote v3 (0.1.1-alpha.17)

- **NSA PP-26-4956:** National Security Agency, "Immediate Actions to Push Toward Post-Quantum", Cybersecurity
  Advisory PP-26-4956, version 1.0, December 2026, 7 pages. Read in full (nsa.gov refuses automated fetches; read
  from a copy).
  - Used: section 1's list of algorithms to flag in an inventory as not approved in CNSA 2.0 or 1.0, which includes
    "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA"; appendix table II (CNSA 1.0: ECDH and ECDSA
    on P-384, SHA-384); table I (CNSA 2.0: ML-KEM-1024, ML-DSA-87, SHA-384 or SHA-512). The advisory doesn't say why
    EdDSA or other curves are flagged, or that they are broken.
  - Where: the move of Remote's classical leg from Curve25519 to P-384 (docs/remote.md, "What v3 changes"); the
    choice of ML-DSA-87's parameter set.
- **OpenSSH commit 5b63da2:** D. Miller, "upstream: switch default key type generated to ECDSA NISTP384; ok markus@",
  openssh-portable (OpenBSD ssh-keygen.c 1.513, 2026-12-03), https://github.com/openssh/openssh-portable/commit/5b63da2.
  Read in full: DEFAULT_KEY_TYPE_NAME "ed25519" -> "ecdsa", DEFAULT_BITS_ECDSA 256 -> 384. No reason given; Ed25519
  is still supported, only the default changed. Where: as the advisory above.
- **Anthropic and OpenAI, joint statement,** "Joint statement from Anthropic and OpenAI on recent advances in
  cryptography", 2026-12-05, https://www.anthropic.com/news/joint-statement-cryptography. Read in full. It says
  weaknesses were found "in the underlying mathematics" of some cryptography in use, reported to the US government,
  and that they "do not affect NIST's post-quantum standards". It names no algorithm or curve, so it says nothing
  about P-384 against Curve25519. Used only as context for the advisory's timing; nothing in pnp depends on it. Its
  NSA and CISA links weren't read (still to pin).
- **Renes, Costello and Batina 2016:** J. Renes, C. Costello, L. Batina, "Complete addition formulas for prime order
  elliptic curves", EUROCRYPT 2016, LNCS 9665, pp. 403-428, https://eprint.iacr.org/2015/1060. Read in full.
  - Used: Algorithm 4 (complete projective addition for a = -3) and Algorithm 6 (doubling for a = -3), transcribed
    step by step with the paper's step numbers; the identity (0 : 1 : 0) needs no special case, so scalar
    multiplication has no branch on secret data.
  - Where: src/p384.c.
- **NTRU Prime round 3:** D. J. Bernstein, B. B. Brumley, M.-S. Chen, C. Chuengsatiansup, T. Lange, A. Marotzke,
  B.-Y. Peng, N. Tuveri, C. van Vredendaal, B.-Y. Yang, "NTRU Prime: round 3", NIST PQC round-3 submission,
  2020-10-07, https://ntruprime.cr.yp.to/nist/ntruprime-20201007.pdf. Read in part.
  - Used: section 2.3 (Streamlined NTRU Prime: key generation retries g until invertible in R/3; encapsulation C =
    (c, HashConfirm(r, K)); decapsulation re-encrypts and chooses, in secret, between HashSession(1, r, C) and
    HashSession(0, ρ, C)); section 3.1 (Hash = the first 32 bytes of SHA-512, with a prefix byte; Encode and Decode,
    Figures 1-2); section 3.2 (HashConfirm, HashSession, Hash_4(K) cached in the private key); section 3.9
    (sntrup1277: p = 1,277, q = 7,879, w = 492); section 4.1 (the field (Z/q)[x]/(x^p - x - 1)); Table 1 (sntrup1277:
    private key 3,059, public key 2,067, ciphertext 1,847; sntrup761: 1,763, 1,158, 1,039), checked by running
    Figure 1's Encode; section 7.2 (pre-quantum Core-SVP 2^270 for sntrup1277) and 8.6 (category 5).
  - pnp's change: none to the scheme. Its own rule on top: a public key must re-encode to its own bytes (Decode
    reduces each value mod its range, so strings Encode never makes would decode).
  - Not read: the security sections (the IND-CCA2 claim is the designers', still to pin), NTRU LPRime. From memory,
    still to pin: NIST didn't select NTRU Prime after round 3.
  - Where: src/sntrup.c, src/rlayer_outer.c, docs/remote-format.md.
- **OpenSSH's sntrup761.c** (public domain; Bernstein, Chuengsatiansup, Lange, van Vredendaal), `$OpenBSD:
  sntrup761.c,v 1.9 2026/01/20`, read in liboqs 0.16.0's copy (src/kem/ntruprime/sntrup761_openssh/): the sampling,
  key generation and encapsulation.
  - Used: Small_random (4p bytes as p 32-bit words, g_i = (((L_i & 0x3fffffff) x 3) >> 30) - 1); Short_random (bit 0
    cleared in the first w words, the others set to (L_i & ~2) | 1, a constant-time sort of the p words, out = (L_i &
    3) - 1); the order of random reads (g until invertible, then f, then ρ's 320 bytes; encapsulation reads r only);
    the private key's layout (f, 1/g, the public key, ρ, Hash_4 of the public key). pnp's code makes the same key
    pairs and ciphertexts from the same random bytes, which the cross-check build compares at sntrup761.
  - pnp's change: words read little-endian explicitly (the reference reads machine order: the same on x86-64).
  - Not read: its arithmetic and decapsulation. Which sntrup1277 reference (SUPERCOP or libntruprime) has known
    answers, and whether it samples the same way, still to pin; until then sntrup1277 itself is checked by pnp's
    own tests and the cross-check's sntrup761 run of the same code.
  - Where: src/sntrup.c, src/xcheck.c, tests/test_pq.c.
- **draft-josefsson-mceliece-05:** S. Josefsson (ed.), the Classic McEliece team, "Classic McEliece", IETF
  Internet-Draft, 2026-06-23, work in progress, https://datatracker.ietf.org/doc/draft-josefsson-mceliece/. Read in
  full. Used: clause 3 (SHAKE256 is Classic McEliece's only symmetric primitive) and 9.1 (PRG and Hash are
  SHAKE256). That puts McEliece on pnp's Keccak code, which is why the outer worker's Keccak trap is lifted around
  McEliece's calls and no others. Where: src/rlayer.c, docs/remote.md.
- **Standards the new code follows, not read for pnp (still to pin):** NIST FIPS 204 (ML-DSA), FIPS 186-5 (ECDSA),
  SP 800-186 (P-384's domain parameters), SP 800-56A Rev. 3 (ECDH: the shared secret as the x-coordinate), SEC 1 v2.0
  (compressed points), RFC 6979 (deterministic nonces, section 3.6's additional data for the hedged form). The code
  was written from what these are generally known to say, and each result is checked against implementations that
  follow them: ML-DSA-87 key generation from a seed, signing with a context (deterministic and hedged) and
  verification against the openssl 3.5 command line; P-384 keys, ECDH, ECDSA and RFC 6979's deterministic nonces
  (pnp's hedge left empty) against the `cryptography` package (OpenSSL); SHA-384 and HMAC-SHA-384 against hashlib
  (tests/p384_mldsa_vectors.py, tests/test_pq.c), and every step again at run time by the cross-check build.
  pnp's P-384 constants (p, n, b, G) are checked only through that: its keys, shared secrets and signatures match
  the `cryptography` package's.
- **Giacon-Heuer-Poettering and X-Wing again:** the outer combiner now has three components (McEliece, sntrup1277,
  ECDH P-384), each secret at a fixed length and every ciphertext in the clear header it hashes, so it is of the same
  GHP18 kind as before; X-Wing's reason for hashing the Diffie-Hellman public keys carries over from X25519 to
  P-384. A written argument for the two layers together, and for ECDH on a prime-order curve as a KEM inside it, is
  still to do.

### HQC-256 (0.1.2-alpha.0)

- **HQC specification, 2026-10-12:** P. Gaborit, C. Aguilar-Melchor, N. Aragon, S. Bettaieb, L. Bidoux,
  O. Blazy, J.-C. Deneuville, E. Persichetti, G. Zémor et al. (23 submitters), "Hamming Quasi-Cyclic (HQC)",
  specification dated 2026-10-12, 72 pages, https://pqc-hqc.org. Read in full (sections 3 and 4 again while writing
  the code). It is the submitters' document, not NIST's standard: FIPS 207 isn't published yet, and if it differs,
  pnp's layout changes with it.
  - Used: section 2.1 (R = F_2[X]/(X^n - 1); F_2^8 with p(X) = X^8 + X^4 + X^3 + X + 1, alpha = 0x03; little-endian
    byte arrays); section 3.1, Table 3 (XOF = SHAKE256; G, I = SHA3-512 and H, J = SHA3-256 of the input followed by
    domain bytes 0, 2, 1, 3); section 3.3 (SampleVect with mask_n = 0x1F; SampleSupport1, rejection at
    rejection_threshold_n = 16,772,367, Table 4; SampleSupport2, support[i] = i + floor(r_i (n - i) / 2^32), then
    duplicates replaced by i from the second-to-last down; ComputeVectorFromSupport; the sampling order r2, e, r1);
    section 3.4 (multiplication without using sparsity, to avoid leaking it; pnp uses Karatsuba over a bit-by-bit
    64 x 64 carry-less product rather than its Toom-Cook); section 3.5 (concatenated code: shortened Reed-Solomon
    [90, 32, 59] over F_2^8, t = 29, the generator polynomial g5 listed, RS.Encode's LFSR, RS.Decode's syndromes,
    Berlekamp's algorithm, error positions at code positions 58-89 and Forney's formula z(b)/sigma_odd(b); the
    RM(1, 7) generator matrix as 8 rows of 16 bytes, duplicated 5 times; dRM.Decode's ExpandAndSum, 7-stage Hadamard
    transform, coefficient 0 corrected by 64 x 5, FindPeaks taking the first largest magnitude); section 3.6
    (HQC-PKE: Keygen, Encrypt, Decrypt); section 3.7 (HQC-KEM: Keygen, Encaps, Decaps with implicit rejection
    J(H(ek) || sigma || c)); Table 8 (HQC-5: n = 57,637, omega = 132, omega_r = omega_e = 150); Table 9 (|ek| = 7,237,
    |dk| = 32, |c| = 14,421, |K| = 32, recomputed); section 4.2 (seed_KEM as the default decapsulation key, and no
    check of an encapsulation key); section 5 (only the AVX2 implementation is claimed constant-time; Table 10, HQC-5
    reference cycles: 37.5M key generation, 74.1M encapsulation, 148.9M decapsulation, which already includes
    rebuilding the key pair from seed_KEM).
  - pnp changed: nothing in the scheme. Its own rule on top: a public key whose 3 padding bits (above bit n - 1) are
    set is refused; SampleVect never makes one, and pnp's multiplication, like the reference's, assumes them zero.
    Every branch the pseudocode takes on secret data (Berlekamp's "if d_mu != 0", the degree comparison, FindPeaks'
    comparisons, the error-position test) is a mask in pnp's code; the reference implementation does the same.
  - Not read: reference [41] (Sendrier, on sampling constant-weight words, whose Algorithm 5 SampleSupport2 follows)
    and reference [24] (Guo et al., TCHES 2022(3), the rejection-sampling timing attack): cited as the specification
    gives them, still to pin. The security analysis (section 6) was read, not checked.
  - Where: src/hqc.c, src/hqc.h, docs/remote-format.md.
- **HQC reference implementation v5.1.0:** the HQC team's repository, https://gitlab.com/pqc-hqc/hqc, main branch
  (files dated 2026-10-26; public domain, its SHA-3 from PQClean); CHANGELOG v5.1.0 lists the 2026-10-12
  specification's changes. Read: src/common/hqc-kem.c, symmetric.c, code.c; src/ref/hqc.c, parsing.c, vector.c,
  gf.c, gf2x.c, reed_muller.c, reed_solomon.c; src/ref/hqc-5/parameters.h; lib/nist-rng/rng.c; tests/kats/test_kat.c.
  pnp's code was written from the specification and compared with this; nothing was copied.
  - Used: the known-answer vectors (kats/ref/hqc-5/PQCkemKAT_32.rsp, 100 vectors; their random bytes come from
    NIST's AES-256 CTR DRBG, which tests/hqc_vectors.py rebuilds to recover each encapsulation's m and salt) and the
    Reed-Solomon vectors (kats/rs/hqc-5/rs.tv: 8 scenarios of 100, clean words, errors in either part, exactly t, more
    than t and the whole word corrupted; 12 of each in tests/hqc_vectors.h). All 800 match pnp's decoder, those beyond
    the code's capacity included, where a decoder differing in any step would give another answer.
  - One difference from the specification's text: the reference derives seed_PKE and sigma from
    SHAKE256(seed_KEM || 0x20), a domain byte (PARAM_K = 32 for HQC-5) that the specification writes as plain
    XOF.Init(seed_KEM). pnp follows the reference, whose vectors it matches; FIPS 207 will settle it.
  - Where: src/hqc.c, tests/hqc_vectors.py, tests/hqc_vectors.h, tests/test_pq.c.
- **liboqs 0.16.0's HQC** (docs/algorithms/kem/hqc.yml: spec-version 2025-08-22) implements the older
  specification, whose weights, F_2^8 polynomial and private-key form differ: it can't cross-check pnp's HQC-256,
  so the cross-check build takes HQC's secret from pnp's own code (src/xcheck.c).

### Background for remote-design.md

docs/remote-design.md explains why PNP Remote's layers hold up as computational security degrades. It leans on the
results below. None of them sets a parameter or a line of code in pnp. Every citation (authors, title, venue,
volume, pages, date, DOI) was checked against Crossref on 2026-11-29. What each paper is used for was checked only
where an entry says so; the rest is from knowledge of the paper and still to pin.

- **Berlekamp, McEliece and van Tilborg 1978:** E. R. Berlekamp, R. J. McEliece, H. C. A. van Tilborg, "On the
  inherent intractability of certain coding problems" (correspondence), IEEE Transactions on Information Theory
  24(3), pp. 384-386, May 1978. doi:10.1109/TIT.1978.1055873.
  - Used: decoding a general binary linear code is NP-complete. Checked against the abstract. A worst-case result
    only: it says nothing about the average case McEliece relies on.
  - Where: docs/remote-design.md section 3.1.
- **Prange 1962:** E. Prange, "The use of information sets in decoding cyclic codes", IRE Transactions on
  Information Theory 8(5), pp. 5-9, September 1962. doi:10.1109/TIT.1962.1057777.
  - Used: information-set decoding, the simplest generic attack on McEliece. The iteration count C(n,t)/C(n-k,t) is
    the usual later analysis of Prange's method, not a formula quoted from the paper (still to pin).
  - pnp's addition: the count evaluated for n = 8192, k = 6528, t = 128, about 2^300, and its square root, about
    2^150, for Grover. An illustration, not Classic McEliece's security estimate.
  - Where: docs/remote-design.md section 3.1.
- **Faugère, Gauthier-Umaña, Otmani, Perret and Tillich 2011:** "A distinguisher for high rate McEliece
  cryptosystems", IEEE Information Theory Workshop (ITW 2011), pp. 282-286, 2011. Journal version: "A Distinguisher
  for High-Rate McEliece Cryptosystems", IEEE Transactions on Information Theory 59(10), pp. 6830-6844, October
  2013. doi:10.1109/TIT.2013.2272036. Open copy: https://eprint.iacr.org/2010/331. Read 2026-12-02 in the
  authors' copy of the journal paper, HAL hal-00776068v1 (deposited 2013-01-14; it may differ in detail from the
  printed version); the ITW 2011 paper wasn't read.
  - Used: the Goppa code distinguishing (GD) problem (Definition 4) and the distinguisher of section IX: the
    dimension of the kernel of a linear system built from the public matrix differs for Goppa and random codes
    only while the rate is close to 1. Table I, for binary Goppa codes of length n = 2^m: degree r < r_max is
    distinguishable, r_max = 20 for m = 13 (asymptotically r_crit = sqrt(2 q^m log q / (m log m)) (1 + o(1)),
    Theorem 3). mceliece8192128 is m = 13, n = 8192, r = t = 128, rate 6528/8192 = 0.797; r_max = 20 is a rate
    of 0.968. Recomputed from Proposition 4's T_Goppa and Table I's criterion (smallest r with N - T_Goppa >=
    2^m - mr): r_max = 20, as printed. The authors' own verdict (section IX): the distinguisher "does not
    undermine the security" of McEliece, only the use of GD as an assumption in security proofs. Superseded for
    this question in 2026 (below, "Classic McEliece in 2026"): kept as the state of knowledge before then.
  - Where: docs/remote-design.md section 3.1.
- **Classic McEliece in 2026.** Read on 2026-12-01: the IACR ePrint abstract pages only (each PDF refused the
  fetch with HTTP 403), so every figure below is the abstract's, and none of the papers' methods were checked.
  - Ghoshal, Ishai, Jain, Sun, "Quasipolynomial Cryptanalysis of the McEliece Cryptosystem (or: PIR Meets McEliece)",
    IACR ePrint 2026/1630 (received 2026-08-07, revised 2026-08-27), https://eprint.iacr.org/2026/1630. Used: a
    classical n^O(log n) distinguisher for Goppa-McEliece that the abstract says applies to all Classic McEliece
    parameter sets considered in the NIST process, with "improved (though not yet practical)" concrete estimates;
    heuristic key recovery. No figures in the abstract.
  - K. Vedenev, "Extending Distinguishing to Key Recovery for Subfield Subcodes of GRS codes", IACR ePrint 2026/1747
    (received 2026-08-20, last revised 2026-11-13), https://eprint.iacr.org/2026/1747. Used: key recovery from about
    one run of the distinguisher, "about 2^90 to 2^101 bit operations for Classic McEliece, excluding memory
    access", heuristic; not broken down by parameter set. The page says the concerns of 2026/1810 don't apply to its
    latest revision.
  - M.-J. O. Saarinen, "Bit Operation Cost of 'Holdout' Key-Recovery Attacks Against Classic McEliece", IACR ePrint
    2026/1786 (received 2026-08-24, revised 2026-09-15), https://eprint.iacr.org/2026/1786. Used: a conditional
    arithmetic estimate of 2^137.48 bit operations (2^55.18 bits of memory) for mceliece8192128, memory traffic not
    counted, below NIST's classical reference level for its category.
  - S. A. Weis, "Improving GIJS Key Recovery for Classic McEliece", IACR ePrint 2026/1984 (version 0.5, revised
    2026-10-06), https://eprint.iacr.org/2026/1984. Used: one run of the attack at 2^89 to 2^98 bit operations with
    free memory, 2^107 to 2^117 with square-root memory cost (the author's best estimate), 2^117 to 2^128 under the
    Classic McEliece guide's rule, across the five parameter sets (not given per set in the abstract); four
    heuristic assumptions tested on small keys; "None of this is close to practical, and a run at full size cannot
    be tested."
  - D. Apon, "An Algebraic-Geometry Lower Bound against the ePrint:2026/1747 McEliece Key-Recovery Attack", IACR
    ePrint 2026/1810 (2026-08-28), https://eprint.iacr.org/2026/1810. Used: under a stated nondegeneracy condition,
    Vedenev's algorithm (as then written) needs more than 259 held positions for mceliece8192128 and costs more than
    2^1500 bit operations there.
  - T. Hemmert (BSI), "Key recovery for the McEliece cryptosystem using higher-order vanishing", IACR ePrint
    2026/1339 (2026-07-02), https://eprint.iacr.org/2026/1339. Read but not used: a separate key-recovery approach,
    conjectured to apply to Classic McEliece's sets at a cost the abstract calls still significantly higher than
    their target level.
  - Still to pin: a BSI statement on Classic McEliece (said to be from October 2026: security lower than assumed, no
    practical attack on the TR-02102-1 parameter sets) wasn't found on bsi.bund.de; the papers' full texts.
  - Where: docs/remote-design.md section 3.1 and its degradation table.
- **Grover 1996:** L. K. Grover, "A fast quantum mechanical algorithm for database search", Proceedings of the 28th
  Annual ACM Symposium on Theory of Computing (STOC '96), pp. 212-219, 1996. doi:10.1145/237814.237866. Open copy:
  https://arxiv.org/abs/quant-ph/9605043.
  - Used: unstructured search in about sqrt(N) steps instead of N. Checked against the abstract. Hence 256-bit keys
    and hash outputs keep about 128 bits against quantum search.
  - Where: docs/remote-design.md sections 1, 3.1, 4, 5, 6 and 9.
- **Shor 1997:** P. W. Shor, "Polynomial-time algorithms for prime factorization and discrete logarithms on a
  quantum computer", SIAM Journal on Computing 26(5), pp. 1484-1509, October 1997.
  doi:10.1137/S0097539795293172. Open copy: https://arxiv.org/abs/quant-ph/9508027.
  - Used: factoring and discrete logarithms fall in polynomial time on a quantum computer, which is why RSA and
    elliptic-curve schemes are left out of PNP Remote. Checked against the abstract.
  - Where: docs/remote-design.md sections 1 and 3.
- **Giacon, Heuer and Poettering 2018:** F. Giacon, F. Heuer, B. Poettering, "KEM combiners", Public-Key
  Cryptography (PKC 2018), LNCS 10769, pp. 190-218, Springer, 2018. doi:10.1007/978-3-319-76578-5_7. Open copy:
  https://eprint.iacr.org/2018/024.
  - Read 2026-12-02 (the full version, ePrint 2018/024). Used: the XOR of the component keys isn't secure against
    chosen-ciphertext attack even when every component is (Lemma 2), nor is XOR followed by a PRF (Lemma 3).
    Theorem 1: if the core function is a split-key PRF (one that stays a PRF while any one of its key inputs is
    secret), the combined KEM is IND-CCA secure while any one component is, with Adv <= 2(Adv_KEMi + Adv_skPRF).
    Lemma 6, in the random-oracle model: H(g(k_1, ..., k_n), c) with g epsilon-almost uniform in the key that is
    secret is a split-key PRF, with advantage at most q_H * epsilon for q_H oracle queries; Example 3:
    concatenating the keys is such a g, with epsilon = 1/|K|. The ciphertext c has to include every component's
    ciphertext. Standard-model alternatives (PRF-then-XOR, Lemma 8 and Theorem 3) aren't used.
  - pnp's changes: each layer has its own combiner, of the concatenation kind above, in the random-oracle model:
    the inner one SHAKE256 over a domain string, FrodoKEM's and ML-KEM's secrets, the whole clear header (every
    ciphertext) and SHA3-256 of both public keys; the outer one BLAKE2b-512 over a domain string, McEliece's and
    X25519's secrets, the same header (X25519's ephemeral key among them), SHA3-256 of McEliece's public key and the
    recipient's X25519 key, then keyed BLAKE2b for each key. The public keys and domain strings are extra binding
    the theorem doesn't need. The inner layer takes 128 bytes of keys, the outer 96.
  - Where: src/rlayer.c (rl_combine_inner, rl_combine_outer), docs/remote.md, docs/remote-format.md,
    docs/remote-design.md section 4.
