/* SLH-DSA-SHAKE-256s (NIST FIPS 205, the stateless hash-based signature formerly SPHINCS+): PNP Remote's identity
 * signatures. Its security rests only on SHAKE256 behaving like a good hash (no number theory, no lattices).
 * Computationally secure only, like everything in PNP Remote. docs/research.md: FIPS 205. */
#ifndef PNP_SLHDSA_H
#define PNP_SLHDSA_H

#include <stddef.h>
#include <stdint.h>

#define PNP_SLH_N 32
#define PNP_SLH_PK 64     /* PK.seed || PK.root */
#define PNP_SLH_SK 128    /* SK.seed || SK.prf || PK.seed || PK.root */
#define PNP_SLH_SIG 29792 /* R || FORS signature || hypertree signature */
#define PNP_SLH_CTX_MAX 255

/* Key pair from 3n = 96 seed bytes (SK.seed || SK.prf || PK.seed), which the caller takes from pnp_rng
 * (FIPS 205 slh_keygen_internal). */
void pnp_slh_keygen(uint8_t pk[PNP_SLH_PK], uint8_t sk[PNP_SLH_SK], const uint8_t seeds[3 * PNP_SLH_N]);

/* Pure SLH-DSA signature of m with context ctx (at most 255 bytes; FIPS 205 slh_sign). addrnd: n fresh random
 * bytes (hedged signing, the default), or NULL for the deterministic variant (opt_rand = PK.seed). Returns 0, or -1
 * if ctx is too long. Slow by design: several seconds. */
int pnp_slh_sign(uint8_t sig[PNP_SLH_SIG], const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                 const uint8_t sk[PNP_SLH_SK], const uint8_t *addrnd);

/* 1 if sig is a valid signature of m under ctx and pk, else 0 (FIPS 205 slh_verify). */
int pnp_slh_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx,
                   size_t ctxlen, const uint8_t pk[PNP_SLH_PK]);

#endif
