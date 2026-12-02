/* BLAKE2b, straight from RFC 7693 (sections 2 and 3, and its Appendix C reference code), unkeyed and keyed. Checked
 * against Python's hashlib.blake2b in tests/test_kdf.c (unkeyed) and tests/test_pq.c (keyed, Remote's outer layer). */
#define _GNU_SOURCE
#include "blake2b.h"

#include <string.h>

static const uint64_t IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

static const uint8_t SIGMA[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

static uint64_t rotr(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static uint64_t load64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}

#define G(a, b, c, d, x, y)                                                                                           \
    do {                                                                                                              \
        v[a] = v[a] + v[b] + (x);                                                                                     \
        v[d] = rotr(v[d] ^ v[a], 32);                                                                                 \
        v[c] = v[c] + v[d];                                                                                           \
        v[b] = rotr(v[b] ^ v[c], 24);                                                                                 \
        v[a] = v[a] + v[b] + (y);                                                                                     \
        v[d] = rotr(v[d] ^ v[a], 16);                                                                                 \
        v[c] = v[c] + v[d];                                                                                           \
        v[b] = rotr(v[b] ^ v[c], 63);                                                                                 \
    } while (0)

/* the compression function F, last = 1 for the final block */
static void compress(struct pnp_blake2b *s, int last)
{
    /* v and m are set in full here (m's zero start only lets gcc -fanalyzer see that SIGMA's indexes, all 0-15,
     * never read an unset word) */
    uint64_t v[16], m[16] = {0};
    memcpy(v, s->h, sizeof s->h);
    memcpy(v + 8, IV, sizeof IV);
    v[12] ^= s->t[0];
    v[13] ^= s->t[1];
    if (last)
        v[14] = ~v[14];
    for (int i = 0; i < 16; i++)
        m[i] = load64(s->b + 8 * i);
    for (int r = 0; r < 12; r++) {
        const uint8_t *z = SIGMA[r];
        G(0, 4, 8, 12, m[z[0]], m[z[1]]);
        G(1, 5, 9, 13, m[z[2]], m[z[3]]);
        G(2, 6, 10, 14, m[z[4]], m[z[5]]);
        G(3, 7, 11, 15, m[z[6]], m[z[7]]);
        G(0, 5, 10, 15, m[z[8]], m[z[9]]);
        G(1, 6, 11, 12, m[z[10]], m[z[11]]);
        G(2, 7, 8, 13, m[z[12]], m[z[13]]);
        G(3, 4, 9, 14, m[z[14]], m[z[15]]);
    }
    for (int i = 0; i < 8; i++)
        s->h[i] ^= v[i] ^ v[i + 8];
    explicit_bzero(v, sizeof v);
    explicit_bzero(m, sizeof m);
}

void pnp_blake2b_init(struct pnp_blake2b *s, size_t outlen)
{
    memset(s, 0, sizeof *s);
    memcpy(s->h, IV, sizeof IV);
    s->h[0] ^= 0x01010000ULL ^ outlen; /* parameter block: digest length, no key, fanout 1, depth 1 */
    s->outlen = outlen;
}

void pnp_blake2b_init_key(struct pnp_blake2b *s, size_t outlen, const uint8_t *key, size_t keylen)
{
    pnp_blake2b_init(s, outlen);
    s->h[0] ^= (uint64_t)keylen << 8; /* the parameter block's key length */
    memcpy(s->b, key, keylen);         /* the key, zero-padded to a whole block, is the first block (RFC 7693 3.3) */
    s->c = sizeof s->b;
}

void pnp_blake2b_key_block(struct pnp_blake2b *s)
{
    /* what update does with a full buffer once more bytes come: the key block is never the last one when a message
     * follows, so compressing it now gives the same state */
    s->t[0] = sizeof s->b;
    compress(s, 0);
    s->c = 0;
}

void pnp_blake2b_update(struct pnp_blake2b *s, const void *in, size_t n)
{
    const uint8_t *p = in;
    while (n) {
        if (s->c == sizeof s->b) { /* full, and more is coming: so it isn't the last block */
            s->t[0] += sizeof s->b;
            if (s->t[0] < sizeof s->b)
                s->t[1]++;
            compress(s, 0);
            s->c = 0;
        }
        size_t take = sizeof s->b - s->c < n ? sizeof s->b - s->c : n;
        memcpy(s->b + s->c, p, take);
        s->c += take;
        p += take;
        n -= take;
    }
}

void pnp_blake2b_final(struct pnp_blake2b *s, uint8_t *out)
{
    s->t[0] += s->c;
    if (s->t[0] < s->c)
        s->t[1]++;
    memset(s->b + s->c, 0, sizeof s->b - s->c);
    compress(s, 1);
    for (size_t i = 0; i < s->outlen; i++)
        out[i] = (uint8_t)(s->h[i / 8] >> (8 * (i % 8)));
    explicit_bzero(s, sizeof *s);
}

void pnp_blake2b(uint8_t *out, size_t outlen, const void *in, size_t n)
{
    struct pnp_blake2b s;
    pnp_blake2b_init(&s, outlen);
    pnp_blake2b_update(&s, in, n);
    pnp_blake2b_final(&s, out);
}
