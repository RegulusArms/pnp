/* BLAKE2b (RFC 7693), unkeyed or keyed, any output length 1..64. Used by Balloon and Argon2id (src/kdf.c), and keyed
 * by PNP Remote's outer layer (src/rlayer.c). */
#ifndef PNP_BLAKE2B_H
#define PNP_BLAKE2B_H

#include <stddef.h>
#include <stdint.h>

#define PNP_BLAKE2B_OUT 64

struct pnp_blake2b {
    uint64_t h[8], t[2];
    uint8_t b[128];
    size_t c;      /* bytes in b */
    size_t outlen;
};

void pnp_blake2b_init(struct pnp_blake2b *s, size_t outlen);
/* keyed BLAKE2b (RFC 7693 section 2.5 and 3.3): key of 1..64 bytes. The message must not be empty. */
void pnp_blake2b_init_key(struct pnp_blake2b *s, size_t outlen, const uint8_t *key, size_t keylen);
/* Compresses the key block straight away (only right after pnp_blake2b_init_key, and only for a message that isn't
 * empty): a copy of the state then hashes each short message with one compression, not two. */
void pnp_blake2b_key_block(struct pnp_blake2b *s);
void pnp_blake2b_update(struct pnp_blake2b *s, const void *in, size_t n);
void pnp_blake2b_final(struct pnp_blake2b *s, uint8_t *out); /* writes outlen bytes, then wipes s */
void pnp_blake2b(uint8_t *out, size_t outlen, const void *in, size_t n);

#endif
