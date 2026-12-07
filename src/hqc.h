/* HQC-256 (Hamming Quasi-Cyclic, category 5; NIST's fifth post-quantum KEM, to be FIPS 207): a key encapsulation
 * mechanism whose security rests on decoding random quasi-cyclic codes, one of PNP Remote's inner-layer KEMs (the
 * code-based one, beside FrodoKEM's and ML-KEM's lattices). Computationally secure only. Written to the HQC team's
 * specification of 2026-10-12 and their reference implementation v5.1.0 (whose known-answer tests it matches):
 * docs/research.md "HQC". */
#ifndef PNP_HQC_H
#define PNP_HQC_H

#include <stdint.h>

#define PNP_HQC_PK 7237 /* encapsulation key: seed_ek (32) || s (n = 57,637 bits in 7,205 bytes) */
#define PNP_HQC_SK 32   /* decapsulation key: seed_KEM, the specification's default form; the rest is rederived */
#define PNP_HQC_CT 14421 /* u (7,205) || v (7,200) || salt (16) */
#define PNP_HQC_SS 32
#define PNP_HQC_KEYGEN_RND 32 /* seed_KEM */
#define PNP_HQC_ENCAPS_RND 48 /* m (32) || salt (16) */

/* rnd: fresh random bytes from pnp_rng (the test vectors pass fixed ones). The specification's HQC-KEM.Keygen with
 * seed_KEM = rnd: sk = rnd. Returns -1 if its working memory can't be had (nothing written), else 0. */
int pnp_hqc_keygen(uint8_t pk[PNP_HQC_PK], uint8_t sk[PNP_HQC_SK], const uint8_t rnd[PNP_HQC_KEYGEN_RND]);

/* HQC-KEM.Encaps with m || salt = rnd, after pnp_hqc_pk_ok (pnp's own check: the specification defines none).
 * Returns -1 for a key that fails it, or when working memory can't be had (nothing written), else 0. */
int pnp_hqc_encaps(uint8_t ct[PNP_HQC_CT], uint8_t ss[PNP_HQC_SS], const uint8_t pk[PNP_HQC_PK],
                   const uint8_t rnd[PNP_HQC_ENCAPS_RND]);

/* HQC-KEM.Decaps: a ciphertext not made for this key gives a pseudorandom secret (implicit rejection), not an
 * error. Returns -1 only when working memory can't be had (ss zeroed), else 0. */
int pnp_hqc_decaps(uint8_t ss[PNP_HQC_SS], const uint8_t ct[PNP_HQC_CT], const uint8_t sk[PNP_HQC_SK]);

/* 1 if s's 3 bits of padding above bit n - 1 (the top 3 bits of the key's last byte) are zero, as SampleVect and
 * every honest key leave them; else 0. Every HQC key pnp reads goes through this (remote.c, bundles). */
int pnp_hqc_pk_ok(const uint8_t pk[PNP_HQC_PK]);

/* tests only: the shortened Reed-Solomon code [90, 32, 59] over GF(2^8) on its own (tests/hqc_vectors.h has the HQC
 * team's vectors, corrupted words beyond the code's capacity included), and a check that the generator polynomial
 * pnp holds is (X + alpha)(X + alpha^2)...(X + alpha^58), and the field's polynomial irreducible with alpha of order
 * 255: 0 if so */
void pnp_hqc_rs_encode(uint8_t cw[90], const uint8_t msg[32]);
void pnp_hqc_rs_decode(uint8_t msg[32], const uint8_t cw[90]);
int pnp_hqc_check_tables(void);

#endif
