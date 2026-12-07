/* SHA-3 and SHAKE (FIPS 202). A plain, readable Keccak-f[1600]: no lane-complementing or unrolling tricks, so it
 * can be checked against the standard's step mappings (theta, rho, pi, chi, iota) line by line. The state's lane
 * (x, y) is a[x + 5y]; bytes go in and out little-endian, as FIPS 202 maps bit strings to lanes. No branch or
 * memory access depends on the data, so it is constant time. */
#define _GNU_SOURCE
#include "keccak.h"

#include <string.h>
#ifdef PNP_TEST
#include <unistd.h>

volatile int pnp_keccak_trap;
#define TRAPPED()                                                                                                      \
    do {                                                                                                               \
        if (pnp_keccak_trap)                                                                                           \
            _exit(12);                                                                                                 \
    } while (0)
#else
#define TRAPPED() ((void)0)
#endif

static const uint64_t round_const[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

/* rho's rotation for lane (x, y), indexed x + 5y (FIPS 202 Table 2) */
static const unsigned rho_off[25] = {
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
};

/* rotate left; the masks make n = 0 well defined without a branch (compilers turn this into one rol) */
static inline uint64_t rotl(uint64_t v, unsigned n)
{
    return (v << (n & 63)) | (v >> ((64 - n) & 63));
}

/* pi's destination for lane x + 5y: (x, y) moves to (y, 2x + 3y mod 5), written out so no % is left in the loop */
static const unsigned pi_dst[25] = {
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
};

void pnp_keccak_f1600(uint64_t a[25])
{
    TRAPPED();
    for (int r = 0; r < 24; r++) {
        uint64_t c[5], d[5], b[25];
        /* theta: each lane gets the parity of two neighbouring columns */
        for (int x = 0; x < 5; x++)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        d[0] = c[4] ^ rotl(c[1], 1);
        d[1] = c[0] ^ rotl(c[2], 1);
        d[2] = c[1] ^ rotl(c[3], 1);
        d[3] = c[2] ^ rotl(c[4], 1);
        d[4] = c[3] ^ rotl(c[0], 1);
        for (int y = 0; y < 25; y += 5)
            for (int x = 0; x < 5; x++)
                a[x + y] ^= d[x];
        /* rho and pi: rotate each lane, then move it to its new place */
        for (int i = 0; i < 25; i++)
            b[pi_dst[i]] = rotl(a[i], rho_off[i]);
        /* chi: the only non-linear step, along each row */
        for (int y = 0; y < 25; y += 5) {
            a[y + 0] = b[y + 0] ^ (~b[y + 1] & b[y + 2]);
            a[y + 1] = b[y + 1] ^ (~b[y + 2] & b[y + 3]);
            a[y + 2] = b[y + 2] ^ (~b[y + 3] & b[y + 4]);
            a[y + 3] = b[y + 3] ^ (~b[y + 4] & b[y + 0]);
            a[y + 4] = b[y + 4] ^ (~b[y + 0] & b[y + 1]);
        }
        /* iota */
        a[0] ^= round_const[r];
    }
}

void pnp_keccak_init(struct pnp_keccak *s, size_t rate, uint8_t pad)
{
    TRAPPED();
    memset(s, 0, sizeof *s);
    s->rate = rate;
    s->pad = pad;
}

/* XOR byte v into the state at byte position i (little-endian lanes) */
static void xor_byte(uint64_t a[25], size_t i, uint8_t v)
{
    a[i / 8] ^= (uint64_t)v << (8 * (i % 8));
}

void pnp_keccak_absorb(struct pnp_keccak *s, const void *in, size_t n)
{
    const uint8_t *p = in;
    while (n--) {
        xor_byte(s->a, s->pos++, *p++);
        if (s->pos == s->rate) {
            pnp_keccak_f1600(s->a);
            s->pos = 0;
        }
    }
}

void pnp_keccak_squeeze(struct pnp_keccak *s, void *out, size_t n)
{
    uint8_t *q = out;
    if (!s->squeezing) {
        /* pad10*1 with the domain bits: the domain byte at the end of the message, 0x80 in the last rate byte
         * (the two can be the same byte) */
        xor_byte(s->a, s->pos, s->pad);
        xor_byte(s->a, s->rate - 1, 0x80);
        pnp_keccak_f1600(s->a);
        s->pos = 0;
        s->squeezing = 1;
    }
    while (n--) {
        if (s->pos == s->rate) {
            pnp_keccak_f1600(s->a);
            s->pos = 0;
        }
        *q++ = (uint8_t)(s->a[s->pos / 8] >> (8 * (s->pos % 8)));
        s->pos++;
    }
}

void pnp_keccak_wipe(struct pnp_keccak *s)
{
    explicit_bzero(s, sizeof *s);
}

static void oneshot(size_t rate, uint8_t pad, void *out, size_t outlen, const void *in, size_t n)
{
    struct pnp_keccak s;
    pnp_keccak_init(&s, rate, pad);
    pnp_keccak_absorb(&s, in, n);
    pnp_keccak_squeeze(&s, out, outlen);
    pnp_keccak_wipe(&s);
}

void pnp_shake128(void *out, size_t outlen, const void *in, size_t n)
{
    oneshot(PNP_SHAKE128_RATE, 0x1f, out, outlen, in, n);
}

void pnp_shake256(void *out, size_t outlen, const void *in, size_t n)
{
    oneshot(PNP_SHAKE256_RATE, 0x1f, out, outlen, in, n);
}

void pnp_sha3_256(uint8_t out[32], const void *in, size_t n)
{
    oneshot(PNP_SHA3_256_RATE, 0x06, out, 32, in, n);
}

void pnp_sha3_512(uint8_t out[64], const void *in, size_t n)
{
    oneshot(PNP_SHA3_512_RATE, 0x06, out, 64, in, n);
}
