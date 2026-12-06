/* Streamlined NTRU Prime (NTRU Prime round-3 specification, 2020-10-07): key generation, encapsulation and
 * decapsulation with implicit rejection. Remote v3's outer layer uses sntrup1277 (p = 1277, q = 7879, w = 492,
 * category 5); the same code runs sntrup761 so the cross-check build can compare it with liboqs, which has only
 * that one. Its only hash is SHA-512 (sha512.c): no Keccak anywhere.
 *
 * Random bytes are taken exactly as the reference code takes them (OpenSSH's sntrup761.c, from SUPERCOP), so that
 * the same bytes give the same keys and ciphertexts: key generation reads 4p bytes for g (again for every g that
 * isn't invertible mod 3), 4p for f, then ceil(p/4) for rho; encapsulation reads 4p bytes for r.
 * docs/research.md: NTRU Prime round 3; OpenSSH's sntrup761.c. */
#ifndef PNP_SNTRUP_H
#define PNP_SNTRUP_H

#include <stddef.h>
#include <stdint.h>

struct pnp_sntrup {
    int p, q, w;
    size_t pk;      /* Rq_encode of h */
    size_t rounded; /* Rounded_encode of c; the ciphertext adds a 32-byte confirmation */
};

extern const struct pnp_sntrup PNP_SNTRUP1277, PNP_SNTRUP761;

#define PNP_SNTRUP_SMALL(P) ((size_t)((P)->p + 3) / 4)
#define PNP_SNTRUP_SK(P) (3 * PNP_SNTRUP_SMALL(P) + (P)->pk + 32) /* f, 1/g, pk, rho, Hash_4(pk) */
#define PNP_SNTRUP_CT(P) ((P)->rounded + 32)
#define PNP_SNTRUP_SS 32

/* sntrup1277's sizes, for fixed-size buffers */
#define PNP_SNTRUP1277_PK 2067
#define PNP_SNTRUP1277_SK 3059
#define PNP_SNTRUP1277_CT 1847
#define PNP_SNTRUP_PMAX 1277

/* rnd fills out with fresh random bytes (a failure is the caller's to record: its bytes are then never used) */
typedef void (*pnp_sntrup_rnd)(void *ctx, uint8_t *out, size_t n);

void pnp_sntrup_keypair(const struct pnp_sntrup *P, uint8_t *pk, uint8_t *sk, pnp_sntrup_rnd rnd, void *ctx);
void pnp_sntrup_enc(const struct pnp_sntrup *P, uint8_t *ct, uint8_t ss[PNP_SNTRUP_SS], const uint8_t *pk,
                    pnp_sntrup_rnd rnd, void *ctx);
/* implicit rejection: a bad ciphertext gives a pseudorandom key, never an error */
void pnp_sntrup_dec(const struct pnp_sntrup *P, uint8_t ss[PNP_SNTRUP_SS], const uint8_t *ct, const uint8_t *sk);
/* pnp's own rule: 1 if pk decodes and encodes back to the same bytes, else 0 */
int pnp_sntrup_pk_ok(const struct pnp_sntrup *P, const uint8_t *pk);

#endif
