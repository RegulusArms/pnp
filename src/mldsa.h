/* ML-DSA-87 (NIST FIPS 204): pure signing with a context string, hedged. The lattice part of every Remote v3
 * signature, beside SLH-DSA (hash functions) and ECDSA P-384 (the classical part). The private key is kept as its
 * 32-byte seed xi and expanded by ML-DSA.KeyGen_internal (Algorithm 6) whenever it's used.
 * docs/research.md: FIPS 204. */
#ifndef PNP_MLDSA_H
#define PNP_MLDSA_H

#include <stddef.h>
#include <stdint.h>

#define PNP_MLDSA_SEED 32  /* xi */
#define PNP_MLDSA_PK 2592  /* rho || t1 */
#define PNP_MLDSA_SIG 4627 /* c~ || z || h */
#define PNP_MLDSA_RND 32   /* fresh bytes per signature (FIPS 204's hedged rnd) */

/* pk from the seed (KeyGen_internal) */
void pnp_mldsa_pub(uint8_t pk[PNP_MLDSA_PK], const uint8_t xi[PNP_MLDSA_SEED]);
/* ML-DSA.Sign (Algorithm 2) with rnd given: fresh bytes for the hedged form, zeros for the deterministic one (the
 * tests). -1 if ctx is longer than 255 bytes. */
int pnp_mldsa_sign(uint8_t sig[PNP_MLDSA_SIG], const uint8_t xi[PNP_MLDSA_SEED], const uint8_t *ctx, size_t ctxlen,
                   const void *m, size_t mlen, const uint8_t rnd[PNP_MLDSA_RND]);
/* ML-DSA.Verify (Algorithm 3): 0 if valid, else -1 */
int pnp_mldsa_verify(const uint8_t sig[PNP_MLDSA_SIG], const uint8_t pk[PNP_MLDSA_PK], const uint8_t *ctx,
                     size_t ctxlen, const void *m, size_t mlen);

#endif
