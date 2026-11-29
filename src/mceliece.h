/* Classic McEliece 8192128 (round-4 specification, non-"f" variant): a key encapsulation mechanism based on
 * decoding random binary Goppa codes, studied since 1978. PNP Remote's third KEM, and its largest instance (a
 * 1.36 MB public key): the assumption is independent of lattices. Computationally secure only.
 * docs/research.md: Classic McEliece.
 *
 * Public keys, ciphertexts and shared secrets are the specification's. The private key is pnp's own layout: it
 * stores the support (alpha_1..alpha_n, the secret field ordering) directly, where the specification stores
 * Benes-network control bits that encode the same permutation more compactly. That keeps the control-bit
 * algorithm out of pnp; the key is 3.5 KB larger. */
#ifndef PNP_MCELIECE_H
#define PNP_MCELIECE_H

#include <stddef.h>
#include <stdint.h>

#define PNP_MCE_PK 1357824 /* the systematic parity-check matrix's right part: mt rows of (n - mt) bits */
#define PNP_MCE_SK 17704   /* delta (32) || c (8) || g (2t) || alpha (2n) || s (n/8) */
#define PNP_MCE_CT 208     /* the syndrome, mt bits */
#define PNP_MCE_SS 32
#define PNP_MCE_SEED 32

/* Fills out with n fresh random bytes (pnp_rng in pnp; fixed bytes in the tests). */
typedef void (*pnp_mce_rnd)(void *ctx, uint8_t *out, size_t n);

/* Key pair from a 32-byte seed delta (seeded key generation: every retry is derived from it). Takes seconds:
 * about 3.5 attempts on average, each a Gaussian elimination of a 1664 x 8192 bit matrix. Returns 0, or -1 if
 * memory for the matrix can't be had or 100 attempts all failed (probability ~10^-15: a sign of broken code). */
int pnp_mce_keygen(uint8_t *pk, uint8_t sk[PNP_MCE_SK], const uint8_t seed[PNP_MCE_SEED]);

/* Encapsulation: a random weight-128 error vector e (drawn through rnd, redrawn while two positions collide),
 * ct = H e, ss = SHAKE256(1 || e || ct). Returns 0. */
int pnp_mce_encaps(uint8_t ct[PNP_MCE_CT], uint8_t ss[PNP_MCE_SS], const uint8_t *pk, pnp_mce_rnd rnd, void *ctx);

/* Decapsulation: decode e from ct; ss = SHAKE256(1 || e || ct), or SHAKE256(0 || s || ct) if decoding fails
 * (implicit rejection, chosen by mask). Returns 0. */
int pnp_mce_decaps(uint8_t ss[PNP_MCE_SS], const uint8_t ct[PNP_MCE_CT], const uint8_t sk[PNP_MCE_SK]);

#endif
