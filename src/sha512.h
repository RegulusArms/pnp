/* SHA-512 (NIST FIPS 180-4): Ed25519 needs it, since RFC 8032 fixes Ed25519's hash as SHA-512 (c25519.c). It's a
 * different design from the rest of PNP Remote's hashing (Merkle-Damgard, SHA-2, where SHAKE256 is a sponge,
 * SHA-3), which is the point of Remote v2's second signature: a weakness in one hash family isn't enough to forge.
 * docs/research.md: FIPS 180-4. */
#ifndef PNP_SHA512_H
#define PNP_SHA512_H

#include <stddef.h>
#include <stdint.h>

struct pnp_sha512 {
    uint64_t h[8];
    uint8_t buf[128];
    size_t pos;     /* bytes in buf */
    uint64_t total; /* bytes absorbed (a message under 2^64 bytes: the 128-bit length's top half is zero) */
};

void pnp_sha512_init(struct pnp_sha512 *s);
void pnp_sha512_update(struct pnp_sha512 *s, const void *in, size_t n);
void pnp_sha512_final(struct pnp_sha512 *s, uint8_t out[64]); /* wipes the state */
void pnp_sha512(uint8_t out[64], const void *in, size_t n);

#endif
