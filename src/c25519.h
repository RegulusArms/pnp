/* Curve25519 for PNP Remote v2 (docs/remote.md): X25519 key agreement (RFC 7748) as a fourth key encapsulation
 * beside Classic McEliece, FrodoKEM and ML-KEM, and Ed25519 signatures (RFC 8032) beside SLH-DSA. Both fall to a
 * quantum computer (Shor); they're there as a hedge against the post-quantum schemes, or pnp's implementations of
 * them, failing to a classical attacker. Computationally secure only, never part of the P = NP claim.
 * docs/research.md: RFC 7748, RFC 8032. */
#ifndef PNP_C25519_H
#define PNP_C25519_H

#include <stddef.h>
#include <stdint.h>

#define PNP_X25519_LEN 32 /* private key, public key and shared secret */
#define PNP_ED_SEED 32    /* an Ed25519 private key is its 32-byte seed (RFC 8032 5.1.5) */
#define PNP_ED_PK 32
#define PNP_ED_SIG 64

/* X25519(k, u) (RFC 7748 section 5): k is clamped here, u's top bit ignored. Returns 0, or -1 when the result is
 * all zeros (u of low order, RFC 7748 section 6.1's check): the caller must refuse it. */
int pnp_x25519(uint8_t out[32], const uint8_t k[32], const uint8_t u[32]);
/* the public key for private key k: X25519(k, 9) */
void pnp_x25519_base(uint8_t pub[32], const uint8_t k[32]);
/* 1 if u is a point whose multiples by a clamped scalar are all zero (low order, on the curve or its twist): such
 * a public key would make every shared secret zero */
int pnp_x25519_low_order(const uint8_t u[32]);

/* Ed25519 (RFC 8032 section 5.1): the public key from a seed; signing (deterministic, as the RFC defines it; the
 * public key is recomputed from the seed, never taken from the caller, so a mismatched one can't leak the key); and
 * strict verification: S below L, A and R canonical encodings, A not of small order, and the cofactorless equation
 * [S]B = R + [k]A compared by encoding. 1 if valid, else 0. */
void pnp_ed25519_pub(uint8_t pk[32], const uint8_t seed[32]);
void pnp_ed25519_sign(uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t seed[32]);
int pnp_ed25519_verify(const uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t pk[32]);

#endif
