/* SHA-512 (sha512.h), FIPS 180-4 sections 4.1.3 (functions), 4.2.3 (constants), 5.1.2 (padding), 5.3.5 (initial
 * value) and 6.4.2 (the computation). Big-endian words throughout. */
#define _GNU_SOURCE
#include "sha512.h"

#include <string.h>

/* the first 64 bits of the fractional parts of the cube roots of the first 80 primes (FIPS 180-4 4.2.3) */
static const uint64_t K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static uint64_t ror(uint64_t x, int n) { return x >> n | x << (64 - n); }

static uint64_t load_be(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = v << 8 | p[i];
    return v;
}

/* one 1024-bit block (FIPS 180-4 6.4.2) */
static void block(uint64_t h[8], const uint8_t *m)
{
    uint64_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int t = 0; t < 16; t++)
        w[t] = load_be(m + 8 * t);
    for (int t = 16; t < 80; t++) {
        uint64_t s0 = ror(w[t - 15], 1) ^ ror(w[t - 15], 8) ^ (w[t - 15] >> 7);
        uint64_t s1 = ror(w[t - 2], 19) ^ ror(w[t - 2], 61) ^ (w[t - 2] >> 6);
        w[t] = s1 + w[t - 7] + s0 + w[t - 16];
    }
    for (int t = 0; t < 80; t++) {
        uint64_t t1 = k + (ror(e, 14) ^ ror(e, 18) ^ ror(e, 41)) + ((e & f) ^ (~e & g)) + K[t] + w[t];
        uint64_t t2 = (ror(a, 28) ^ ror(a, 34) ^ ror(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += k;
    explicit_bzero(w, sizeof w); /* the message schedule (a memset here may be left out by the compiler) */
}

void pnp_sha512_init(struct pnp_sha512 *s)
{
    static const uint64_t iv[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                                   0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                                   0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
    memcpy(s->h, iv, sizeof iv);
    s->pos = 0;
    s->total = 0;
}

/* SHA-384: the same computation from its own initial value (FIPS 180-4 5.3.4), the output cut to 48 bytes (6.5) */
void pnp_sha384_init(struct pnp_sha512 *s)
{
    static const uint64_t iv[8] = {0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL,
                                   0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
                                   0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
    memcpy(s->h, iv, sizeof iv);
    s->pos = 0;
    s->total = 0;
}

void pnp_sha512_update(struct pnp_sha512 *s, const void *in, size_t n)
{
    const uint8_t *p = in;
    s->total += n;
    while (n) {
        size_t k = 128 - s->pos < n ? 128 - s->pos : n;
        memcpy(s->buf + s->pos, p, k);
        s->pos += k, p += k, n -= k;
        if (s->pos == 128) {
            block(s->h, s->buf);
            s->pos = 0;
        }
    }
}

void pnp_sha512_final(struct pnp_sha512 *s, uint8_t out[64])
{
    uint64_t bits = s->total << 3;
    uint8_t hi = (uint8_t)(s->total >> 61); /* the bits of the length beyond 64 */
    s->buf[s->pos++] = 0x80;                 /* 5.1.2: a 1 bit, zeros, then the 128-bit length */
    if (s->pos > 112) {
        memset(s->buf + s->pos, 0, 128 - s->pos);
        block(s->h, s->buf);
        s->pos = 0;
    }
    memset(s->buf + s->pos, 0, 128 - s->pos);
    s->buf[119] = hi;
    for (int i = 0; i < 8; i++)
        s->buf[120 + i] = (uint8_t)(bits >> (56 - 8 * i));
    block(s->h, s->buf);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            out[8 * i + j] = (uint8_t)(s->h[i] >> (56 - 8 * j));
    explicit_bzero(s, sizeof *s);
}

void pnp_sha512(uint8_t out[64], const void *in, size_t n)
{
    struct pnp_sha512 s;
    pnp_sha512_init(&s);
    pnp_sha512_update(&s, in, n);
    pnp_sha512_final(&s, out);
}

void pnp_sha384_final(struct pnp_sha512 *s, uint8_t out[48])
{
    uint8_t full[64];
    pnp_sha512_final(s, full);
    memcpy(out, full, 48);
    explicit_bzero(full, sizeof full);
}

void pnp_sha384(uint8_t out[48], const void *in, size_t n)
{
    struct pnp_sha512 s;
    pnp_sha384_init(&s);
    pnp_sha512_update(&s, in, n);
    pnp_sha384_final(&s, out);
}

/* HMAC-SHA-384 (FIPS 198-1 / RFC 2104): block 128 bytes; a key longer than that is hashed first */
void pnp_hmac384_init(struct pnp_hmac384 *h, const uint8_t *key, size_t klen)
{
    uint8_t k[128] = {0}, pad[128];
    if (klen > 128)
        pnp_sha384(k, key, klen);
    else
        memcpy(k, key, klen);
    for (int i = 0; i < 128; i++)
        pad[i] = k[i] ^ 0x36;
    pnp_sha384_init(&h->in);
    pnp_sha512_update(&h->in, pad, 128);
    for (int i = 0; i < 128; i++)
        pad[i] = k[i] ^ 0x5c;
    pnp_sha384_init(&h->out);
    pnp_sha512_update(&h->out, pad, 128);
    explicit_bzero(k, sizeof k);
    explicit_bzero(pad, sizeof pad);
}

void pnp_hmac384_update(struct pnp_hmac384 *h, const void *in, size_t n) { pnp_sha512_update(&h->in, in, n); }

void pnp_hmac384_final(struct pnp_hmac384 *h, uint8_t out[48])
{
    uint8_t ih[48];
    pnp_sha384_final(&h->in, ih);
    pnp_sha512_update(&h->out, ih, 48);
    pnp_sha384_final(&h->out, out);
    explicit_bzero(ih, sizeof ih);
}
