/* FrodoKEM-1344-SHAKE: a key encapsulation mechanism based on plain (unstructured) Learning With Errors, one of
 * PNP Remote's three KEMs. This is the salted FrodoKEM (not the ephemeral eFrodoKEM), the variant suited to keys
 * that receive more than one ciphertext. Computationally secure only. docs/research.md: FrodoKEM. */
#ifndef PNP_FRODO_H
#define PNP_FRODO_H

#include <stdint.h>

#define PNP_FRODO_PK 21520 /* seedA (16) || b (n nbar 16 bits) */
#define PNP_FRODO_SK 43088 /* s (32) || pk || S^T (2 n nbar) || H(pk) (32) */
#define PNP_FRODO_CT 21696 /* c1 (n nbar 16 bits) || c2 (nbar^2 16 bits) || salt (64) */
#define PNP_FRODO_SS 32
#define PNP_FRODO_KEYGEN_RND 112 /* s (32) || seedSE (64) || z (16) */
#define PNP_FRODO_ENCAPS_RND 96  /* mu (32) || salt (64) */

/* rnd: fresh random bytes from pnp_rng (the test vectors pass fixed ones). */
void pnp_frodo_keygen(uint8_t pk[PNP_FRODO_PK], uint8_t sk[PNP_FRODO_SK], const uint8_t rnd[PNP_FRODO_KEYGEN_RND]);
void pnp_frodo_encaps(uint8_t ct[PNP_FRODO_CT], uint8_t ss[PNP_FRODO_SS], const uint8_t pk[PNP_FRODO_PK],
                      const uint8_t rnd[PNP_FRODO_ENCAPS_RND]);
/* Always gives a 32-byte secret: for a ciphertext that wasn't made for this key, a pseudorandom one derived from
 * the secret s (implicit rejection), so a forged ciphertext shows up only later, as a failed integrity check. */
void pnp_frodo_decaps(uint8_t ss[PNP_FRODO_SS], const uint8_t ct[PNP_FRODO_CT], const uint8_t sk[PNP_FRODO_SK]);

#endif
