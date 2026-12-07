/* SHA-512 and SHA-384 (NIST FIPS 180-4), and HMAC-SHA-384 (RFC 2104). sntrup1277 hashes with SHA-512 (sntrup.c),
 * ECDSA P-384 signs SHA-384 digests and draws its nonces from RFC 6979's HMAC-SHA-384 generator (p384.c), and the
 * composite digest D and the fingerprint each carry a SHA-512 half (remote.c). It's a different design from the rest
 * of PNP Remote's hashing (Merkle-Damgard, SHA-2, where SHAKE256 is a sponge, SHA-3): a weakness in one hash family
 * isn't enough to forge, and the outer layer's path has no Keccak at all (rlayer_outer.c). docs/research.md:
 * FIPS 180-4. */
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

/* SHA-384 (FIPS 180-4 5.3.4, 6.5): SHA-512's computation with its own initial value, cut to 48 bytes. ECDSA P-384
 * hashes with it, and RFC 6979's nonces use HMAC-SHA-384 (p384.c). Same state, same update. */
void pnp_sha384_init(struct pnp_sha512 *s);
void pnp_sha384_final(struct pnp_sha512 *s, uint8_t out[48]); /* wipes the state */
void pnp_sha384(uint8_t out[48], const void *in, size_t n);

struct pnp_hmac384 {
    struct pnp_sha512 in, out;
};
void pnp_hmac384_init(struct pnp_hmac384 *h, const uint8_t *key, size_t klen);
void pnp_hmac384_update(struct pnp_hmac384 *h, const void *in, size_t n);
void pnp_hmac384_final(struct pnp_hmac384 *h, uint8_t out[48]); /* wipes both states */

#endif
