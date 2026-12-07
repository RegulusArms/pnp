/* Streamlined NTRU Prime (sntrup.h), from the round-3 specification (sections 2.3 and 3) with the reference code's
 * byte-level choices (OpenSSH's sntrup761.c: sampling, Encode/Decode's order, the private key's layout), written
 * for any (p, q, w). Field elements of R/q are kept centered in [-(q-1)/2, (q-1)/2], small elements in {-1, 0, 1}.
 * Everything that touches a secret runs without secret-dependent branches or memory indexes: reductions are
 * Barrett-style multiplications, choices are masks, sorting is a fixed network, the inversions are the constant-time
 * gcd the reference uses (Bernstein-Yang style: 2p - 1 fixed steps). */
#define _GNU_SOURCE
#include "sntrup.h"

#include "sha512.h"

#include <string.h>

#define PMAX PNP_SNTRUP_PMAX /* local arrays are PMAX long and only p entries are used; they start as zeros because
                                 * make analyze's checkers can't see that p <= PMAX and take the rest as unset */

const struct pnp_sntrup PNP_SNTRUP1277 = {1277, 7879, 492, 2067, 1815};
const struct pnp_sntrup PNP_SNTRUP761 = {761, 4591, 286, 1158, 1007};

typedef int8_t small;
typedef int16_t fq;

/* -1 if v < 0, else 0: the sign as a mask, by an unsigned shift (shifting a negative int is not portable C) */
static int32_t neg(int32_t v) { return -(int32_t)((uint32_t)v >> 31); }

/* x mod m into [-(m-1)/2, (m-1)/2], m odd and below 2^14, |x| < 2^30 (every caller stays below 2^26): Barrett with
 * v = floor(2^32 / m). u = x + off < 2^32, so u v < 2^64 and the estimate t is floor(u / m) or one less. */
static int32_t freeze(int32_t x, int32_t m)
{
    uint64_t v = ((uint64_t)1 << 32) / (uint64_t)m;                      /* m is public: division on public data */
    uint64_t off = (((uint64_t)1 << 30) / (uint64_t)m + 1) * (uint64_t)m; /* a multiple of m above 2^30 */
    uint64_t u = (uint64_t)((int64_t)x + (int64_t)off);
    uint64_t t = (u * v) >> 32;
    int32_t r = (int32_t)(u - t * (uint64_t)m);                          /* in [0, 2m) */
    r -= m & ~neg(r - m);                                               /* [0, m) */
    r -= m & neg((m - 1) / 2 - r);                                       /* centered */
    return r;
}

static small f3(int32_t x) { return (small)freeze(x, 3); }
static fq fqf(int32_t x, int q) { return (fq)freeze(x, q); }

static int32_t nonzero_mask(int32_t x) { return neg(x | -x); } /* -1 if x != 0, else 0 */
static int32_t negative_mask(int32_t x) { return neg(x); }          /* -1 if x < 0 */

/* ---- arithmetic in R = Z[x]/(x^p - x - 1): x^p = x + 1 ---- */

static void r3_mult(const struct pnp_sntrup *P, small *h, const small *f, const small *g)
{
    int p = P->p;
    int16_t fg[2 * PMAX - 1] = {0};
    for (int i = 0; i < p; i++)
        for (int j = 0; j < p; j++)
            fg[i + j] = (int16_t)(fg[i + j] + f[i] * g[j]);
    for (int i = 2 * p - 2; i >= p; i--) { /* x^i = x^(i-p) (x + 1) */
        fg[i - p] = (int16_t)(fg[i - p] + fg[i]);
        fg[i - p + 1] = (int16_t)(fg[i - p + 1] + fg[i]);
    }
    for (int i = 0; i < p; i++)
        h[i] = f3(fg[i]);
}

static void rq_mult_small(const struct pnp_sntrup *P, fq *h, const fq *f, const small *g)
{
    int p = P->p;
    int32_t fg[2 * PMAX - 1] = {0};
    for (int i = 0; i < p; i++)
        for (int j = 0; j < p; j++)
            fg[i + j] += f[i] * (int32_t)g[j];
    for (int i = 2 * p - 2; i >= p; i--) {
        fg[i - p] += fg[i];
        fg[i - p + 1] += fg[i];
    }
    for (int i = 0; i < p; i++)
        h[i] = fqf(fg[i], P->q);
    explicit_bzero(fg, sizeof fg);
}

/* 1 / a mod q by a^(q-2): q is prime and the exponent public */
static fq fq_recip(fq a, int q)
{
    int32_t r = 1;
    for (int i = 0; i < q - 2; i++)
        r = fqf(r * a, q);
    return (fq)r;
}

/* out = 1 / in in R/3; returns 0 if in is invertible, else -1 (the reference's R3_recip: 2p - 1 divstep-like
 * steps on the reversed polynomials, swaps and updates by masks) */
static int r3_recip(const struct pnp_sntrup *P, small *out, const small *in)
{
    int p = P->p;
    small f[PMAX + 1], g[PMAX + 1], v[PMAX + 1], r[PMAX + 1];
    int32_t delta = 1;
    memset(v, 0, sizeof v);
    memset(r, 0, sizeof r);
    r[0] = 1;
    memset(f, 0, sizeof f);
    f[0] = 1;
    f[p - 1] = f[p] = -1; /* the modulus x^p - x - 1, reversed */
    for (int i = 0; i < p; i++)
        g[p - 1 - i] = in[i];
    g[p] = 0;
    for (int loop = 0; loop < 2 * p - 1; loop++) {
        for (int i = p; i > 0; i--)
            v[i] = v[i - 1];
        v[0] = 0;
        int32_t sign = -g[0] * f[0];
        int32_t swap = negative_mask(-delta) & nonzero_mask(g[0]);
        delta ^= swap & (delta ^ -delta);
        delta += 1;
        for (int i = 0; i < p + 1; i++) {
            small t = (small)(swap & (f[i] ^ g[i]));
            f[i] ^= t;
            g[i] ^= t;
            t = (small)(swap & (v[i] ^ r[i]));
            v[i] ^= t;
            r[i] ^= t;
        }
        for (int i = 0; i < p + 1; i++)
            g[i] = f3(g[i] + sign * f[i]);
        for (int i = 0; i < p + 1; i++)
            r[i] = f3(r[i] + sign * v[i]);
        for (int i = 0; i < p; i++)
            g[i] = g[i + 1];
        g[p] = 0;
    }
    int32_t sign = f[0];
    for (int i = 0; i < p; i++)
        out[i] = (small)(sign * v[p - 1 - i]);
    explicit_bzero(f, sizeof f);
    explicit_bzero(g, sizeof g);
    explicit_bzero(v, sizeof v);
    explicit_bzero(r, sizeof r);
    return nonzero_mask(delta);
}

/* out = 1 / (3 in) in R/q (the reference's Rq_recip3) */
static void rq_recip3(const struct pnp_sntrup *P, fq *out, const small *in)
{
    int p = P->p, q = P->q;
    fq f[PMAX + 1], g[PMAX + 1], v[PMAX + 1], r[PMAX + 1];
    int32_t delta = 1;
    memset(v, 0, sizeof v);
    memset(r, 0, sizeof r);
    r[0] = fq_recip(3, q);
    memset(f, 0, sizeof f);
    f[0] = 1;
    f[p - 1] = f[p] = -1;
    for (int i = 0; i < p; i++)
        g[p - 1 - i] = in[i];
    g[p] = 0;
    for (int loop = 0; loop < 2 * p - 1; loop++) {
        for (int i = p; i > 0; i--)
            v[i] = v[i - 1];
        v[0] = 0;
        int32_t swap = negative_mask(-delta) & nonzero_mask(g[0]);
        delta ^= swap & (delta ^ -delta);
        delta += 1;
        for (int i = 0; i < p + 1; i++) {
            fq t = (fq)(swap & (f[i] ^ g[i]));
            f[i] ^= t;
            g[i] ^= t;
            t = (fq)(swap & (v[i] ^ r[i]));
            v[i] ^= t;
            r[i] ^= t;
        }
        int32_t f0 = f[0], g0 = g[0];
        for (int i = 0; i < p + 1; i++)
            g[i] = fqf(f0 * g[i] - g0 * f[i], q);
        for (int i = 0; i < p + 1; i++)
            r[i] = fqf(f0 * r[i] - g0 * v[i], q);
        for (int i = 0; i < p; i++)
            g[i] = g[i + 1];
        g[p] = 0;
    }
    fq scale = fq_recip(f[0], q);
    for (int i = 0; i < p; i++)
        out[i] = fqf(scale * (int32_t)v[p - 1 - i], q);
    explicit_bzero(f, sizeof f);
    explicit_bzero(g, sizeof g);
    explicit_bzero(v, sizeof v);
    explicit_bzero(r, sizeof r);
}

/* ---- encodings (specification Figures 1 and 2; the reference's Encode/Decode) ---- */

/* Encode and Decode recurse on half as many values each time (11 levels for p = 1,277); every level's arrays come
 * from one scratch area the caller passes, so the levels together need at most len + 12 entries per array. */
#define WORK (PMAX + 16)

/* Encode R (each R[i] < M[i] <= 2^14) into bytes; returns the bytes written. Public data only.
 * work: 2 x WORK entries. */
static size_t encode(uint8_t *out, const uint16_t *R, const uint16_t *M, int len, uint16_t *work)
{
    uint8_t *o = out;
    if (len == 1) {
        uint16_t r = R[0], m = M[0];
        while (m > 1) {
            *o++ = (uint8_t)r;
            r >>= 8;
            m = (uint16_t)((m + 255) >> 8);
        }
        return (size_t)(o - out);
    }
    int h = (len + 1) / 2, i;
    uint16_t *R2 = work, *M2 = work + h;
    for (i = 0; i < len - 1; i += 2) {
        uint32_t m0 = M[i];
        uint32_t r = R[i] + R[i + 1] * m0;
        uint32_t m = M[i + 1] * m0;
        while (m >= 16384) {
            *o++ = (uint8_t)r;
            r >>= 8;
            m = (m + 255) >> 8;
        }
        R2[i / 2] = (uint16_t)r;
        M2[i / 2] = (uint16_t)m;
    }
    if (i < len) {
        R2[i / 2] = R[i];
        M2[i / 2] = M[i];
    }
    return (size_t)(o - out) + encode(o, R2, M2, h, work + 2 * h);
}

/* Decode (Figure 2): every output reduced mod its M[i], so strings Encode never writes still decode (hence
 * pnp_sntrup_pk_ok). Public data only. w16: 3 x WORK entries, w32: WORK. */
static void decode(uint16_t *out, const uint8_t *S, const uint16_t *M, int len, uint16_t *w16, uint32_t *w32)
{
    if (len == 1) {
        if (M[0] == 1)
            *out = 0;
        else if (M[0] <= 256)
            *out = (uint16_t)(S[0] % M[0]);
        else
            *out = (uint16_t)((S[0] + ((uint32_t)S[1] << 8)) % M[0]);
        return;
    }
    int h = (len + 1) / 2, i;
    uint16_t *R2 = w16, *M2 = w16 + h, *bottomr = w16 + 2 * h;
    uint32_t *bottomt = w32;
    for (i = 0; i < len - 1; i += 2) {
        uint32_t m = M[i] * (uint32_t)M[i + 1];
        if (m > 256 * 16383) {
            bottomt[i / 2] = 256 * 256;
            bottomr[i / 2] = (uint16_t)(S[0] + 256 * S[1]);
            S += 2;
            M2[i / 2] = (uint16_t)((((m + 255) >> 8) + 255) >> 8);
        } else if (m >= 16384) {
            bottomt[i / 2] = 256;
            bottomr[i / 2] = S[0];
            S += 1;
            M2[i / 2] = (uint16_t)((m + 255) >> 8);
        } else {
            bottomt[i / 2] = 1;
            bottomr[i / 2] = 0;
            M2[i / 2] = (uint16_t)m;
        }
    }
    if (i < len)
        M2[i / 2] = M[i];
    decode(R2, S, M2, h, w16 + 3 * h, w32 + h);
    for (i = 0; i < len - 1; i += 2) {
        uint32_t r = bottomr[i / 2] + bottomt[i / 2] * R2[i / 2];
        *out++ = (uint16_t)(r % M[i]);
        *out++ = (uint16_t)((r / M[i]) % M[i + 1]);
    }
    if (i < len)
        *out = R2[i / 2];
}

static void rq_encode(const struct pnp_sntrup *P, uint8_t *s, const fq *r)
{
    uint16_t R[PMAX] = {0}, M[PMAX] = {0}, work[2 * WORK] = {0};
    for (int i = 0; i < P->p; i++) {
        R[i] = (uint16_t)(r[i] + (P->q - 1) / 2);
        M[i] = (uint16_t)P->q;
    }
    encode(s, R, M, P->p, work);
}

static void rq_decode(const struct pnp_sntrup *P, fq *r, const uint8_t *s)
{
    uint16_t R[PMAX], M[PMAX] = {0}, w16[3 * WORK]; /* M = {0}: gcc can't see p <= PMAX */
    uint32_t w32[WORK];
    for (int i = 0; i < P->p; i++)
        M[i] = (uint16_t)P->q;
    decode(R, s, M, P->p, w16, w32);
    for (int i = 0; i < P->p; i++)
        r[i] = (fq)(R[i] - (P->q - 1) / 2);
}

static void rounded_encode(const struct pnp_sntrup *P, uint8_t *s, const fq *r)
{
    uint16_t R[PMAX] = {0}, M[PMAX] = {0}, work[2 * WORK] = {0};
    for (int i = 0; i < P->p; i++) {
        R[i] = (uint16_t)((r[i] + (P->q - 1) / 2) / 3); /* r is a multiple of 3 away from -(q-1)/2 */
        M[i] = (uint16_t)((P->q + 2) / 3);
    }
    encode(s, R, M, P->p, work);
}

static void rounded_decode(const struct pnp_sntrup *P, fq *r, const uint8_t *s)
{
    uint16_t R[PMAX], M[PMAX] = {0}, w16[3 * WORK];
    uint32_t w32[WORK];
    for (int i = 0; i < P->p; i++)
        M[i] = (uint16_t)((P->q + 2) / 3);
    decode(R, s, M, P->p, w16, w32);
    for (int i = 0; i < P->p; i++)
        r[i] = (fq)(R[i] * 3 - (P->q - 1) / 2);
}

/* small elements, 4 to a byte as value + 1; p = 1 mod 4 for both sets, so the last byte holds one */
static void small_encode(const struct pnp_sntrup *P, uint8_t *s, const small *f)
{
    int i;
    for (i = 0; i < P->p / 4; i++) {
        unsigned x = 0;
        for (int j = 0; j < 4; j++)
            x += (unsigned)(f[4 * i + j] + 1) << (2 * j);
        s[i] = (uint8_t)x;
    }
    s[i] = (uint8_t)(f[4 * i] + 1);
}

static void small_decode(const struct pnp_sntrup *P, small *f, const uint8_t *s)
{
    int i;
    for (i = 0; i < P->p / 4; i++)
        for (int j = 0; j < 4; j++)
            f[4 * i + j] = (small)((s[i] >> (2 * j) & 3) - 1);
    f[4 * i] = (small)((s[i] & 3) - 1);
}

/* ---- hashing (section 3.1): Hash_b(z) = first 32 bytes of SHA-512(b || z) ---- */

static void hash_prefix(uint8_t out[32], int b, const uint8_t *in, size_t n)
{
    struct pnp_sha512 s;
    uint8_t pre = (uint8_t)b, h[64];
    pnp_sha512_init(&s);
    pnp_sha512_update(&s, &pre, 1);
    pnp_sha512_update(&s, in, n);
    pnp_sha512_final(&s, h);
    memcpy(out, h, 32);
    explicit_bzero(h, sizeof h);
}

/* HashConfirm = Hash_2(Hash_3(r) || Hash_4(K)) */
static void hash_confirm(const struct pnp_sntrup *P, uint8_t out[32], const uint8_t *r_enc, const uint8_t cache[32])
{
    uint8_t x[64];
    hash_prefix(x, 3, r_enc, PNP_SNTRUP_SMALL(P));
    memcpy(x + 32, cache, 32);
    hash_prefix(out, 2, x, 64);
    explicit_bzero(x, sizeof x);
}

/* HashSession(b, y, C) = Hash_b(Hash_3(y) || C) */
static void hash_session(const struct pnp_sntrup *P, uint8_t out[32], int b, const uint8_t *y, const uint8_t *ct)
{
    uint8_t x[32 + PNP_SNTRUP1277_CT];
    size_t cl = PNP_SNTRUP_CT(P);
    hash_prefix(x, 3, y, PNP_SNTRUP_SMALL(P));
    memcpy(x + 32, ct, cl);
    hash_prefix(out, b, x, 32 + cl);
    explicit_bzero(x, 32);
}

/* ---- sampling, as the reference does it ---- */

static uint32_t le32(const uint8_t *b) { return b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24; }

/* constant-time sort of n words: Batcher's merge exchange (Knuth, TAOCP 5.2.2, Algorithm M), a fixed network */
static void sort_u32(uint32_t *x, int n)
{
    if (n < 2)
        return;
    int t = 0;
    while ((1 << t) < n)
        t++;
    for (int p = 1 << (t - 1); p > 0; p >>= 1) {
        int q = 1 << (t - 1), r = 0, d = p;
        for (;;) {
            for (int i = 0; i < n - d; i++)
                if ((i & p) == r) { /* the network's shape: depends on n only */
                    uint32_t a = x[i], b = x[i + d];
                    uint32_t swap = (uint32_t)0 - (uint32_t)(((uint64_t)b - a) >> 63); /* b < a */
                    uint32_t c = swap & (a ^ b);
                    x[i] = a ^ c;
                    x[i + d] = b ^ c;
                }
            if (q == p)
                break;
            d = q - p;
            q >>= 1;
            r = p;
        }
    }
}

/* Short_random: p words; the first w get bit 0 cleared (+-1 after the sort), the rest (x & ~2) | 1 (0); sorting
 * scatters the w non-zero entries */
static void short_random(const struct pnp_sntrup *P, small *out, pnp_sntrup_rnd rnd, void *ctx)
{
    uint8_t b[4 * PMAX];
    uint32_t L[PMAX] = {0};
    rnd(ctx, b, 4 * (size_t)P->p);
    for (int i = 0; i < P->p; i++)
        L[i] = le32(b + 4 * i);
    for (int i = 0; i < P->w; i++)
        L[i] &= (uint32_t)-2;
    for (int i = P->w; i < P->p; i++)
        L[i] = (L[i] & (uint32_t)-3) | 1;
    sort_u32(L, P->p);
    for (int i = 0; i < P->p; i++)
        out[i] = (small)((L[i] & 3) - 1);
    explicit_bzero(b, sizeof b);
    explicit_bzero(L, sizeof L);
}

static void small_random(const struct pnp_sntrup *P, small *out, pnp_sntrup_rnd rnd, void *ctx)
{
    uint8_t b[4 * PMAX];
    rnd(ctx, b, 4 * (size_t)P->p);
    for (int i = 0; i < P->p; i++)
        out[i] = (small)((((le32(b + 4 * i) & 0x3fffffff) * 3) >> 30) - 1);
    explicit_bzero(b, sizeof b);
}

/* ---- the scheme ---- */

static void encrypt(const struct pnp_sntrup *P, fq *c, const small *r, const fq *h)
{
    fq hr[PMAX] = {0};
    rq_mult_small(P, hr, h, r);
    for (int i = 0; i < P->p; i++) /* Round: to the nearest multiple of 3 */
        c[i] = (fq)(hr[i] - f3(hr[i]));
}

/* What the wipes in these functions can't reach: values the compiler keeps in registers and spills to the stack.
 * Key generation, encapsulation and decapsulation each run in a function of their own (noinline), at most about
 * 64 KiB deep; their public entry points then call this, which zeroes 96 KiB from just below them. */
static __attribute__((noinline)) void scrub_stack(void)
{
    uint8_t z[96 << 10];
    explicit_bzero(z, sizeof z);
    __asm__ __volatile__("" : : "r"(z) : "memory"); /* z is used: the wipe is kept */
}

static __attribute__((noinline)) void s_keypair(const struct pnp_sntrup *P, uint8_t *pk, uint8_t *sk,
                                                pnp_sntrup_rnd rnd, void *ctx)
{
    small g[PMAX] = {0}, f[PMAX] = {0}, ginv[PMAX] = {0};
    fq finv[PMAX] = {0}, h[PMAX] = {0};
    size_t sb = PNP_SNTRUP_SMALL(P);
    for (;;) { /* g must be invertible mod 3: each g drawn anew, the count of discarded ones is all that leaks */
        small_random(P, g, rnd, ctx);
        if (r3_recip(P, ginv, g) == 0)
            break;
    }
    short_random(P, f, rnd, ctx);
    rq_recip3(P, finv, f);
    rq_mult_small(P, h, finv, g); /* h = g / (3 f) */
    rq_encode(P, pk, h);
    small_encode(P, sk, f);
    small_encode(P, sk + sb, ginv);
    memcpy(sk + 2 * sb, pk, P->pk);
    rnd(ctx, sk + 2 * sb + P->pk, sb);                            /* rho */
    hash_prefix(sk + 3 * sb + P->pk, 4, pk, P->pk);               /* the cached Hash_4(K) */
    explicit_bzero(g, sizeof g);
    explicit_bzero(f, sizeof f);
    explicit_bzero(ginv, sizeof ginv);
    explicit_bzero(finv, sizeof finv);
}

/* Hide: r's encoding, the rounded ciphertext and its confirmation */
static void hide(const struct pnp_sntrup *P, uint8_t *ct, uint8_t *r_enc, const small *r, const uint8_t *pk,
                 const uint8_t cache[32])
{
    fq h[PMAX] = {0}, c[PMAX] = {0};
    small_encode(P, r_enc, r);
    rq_decode(P, h, pk);
    encrypt(P, c, r, h);
    rounded_encode(P, ct, c);
    hash_confirm(P, ct + P->rounded, r_enc, cache);
}

void pnp_sntrup_keypair(const struct pnp_sntrup *P, uint8_t *pk, uint8_t *sk, pnp_sntrup_rnd rnd, void *ctx)
{
    s_keypair(P, pk, sk, rnd, ctx);
    scrub_stack();
}

static __attribute__((noinline)) void s_enc(const struct pnp_sntrup *P, uint8_t *ct, uint8_t ss[PNP_SNTRUP_SS],
                                            const uint8_t *pk, pnp_sntrup_rnd rnd, void *ctx)
{
    small r[PMAX] = {0};
    uint8_t r_enc[(PMAX + 3) / 4], cache[32];
    hash_prefix(cache, 4, pk, P->pk);
    short_random(P, r, rnd, ctx);
    hide(P, ct, r_enc, r, pk, cache);
    hash_session(P, ss, 1, r_enc, ct);
    explicit_bzero(r, sizeof r);
    explicit_bzero(r_enc, sizeof r_enc);
}

void pnp_sntrup_enc(const struct pnp_sntrup *P, uint8_t *ct, uint8_t ss[PNP_SNTRUP_SS], const uint8_t *pk,
                    pnp_sntrup_rnd rnd, void *ctx)
{
    s_enc(P, ct, ss, pk, rnd, ctx);
    scrub_stack();
}

static __attribute__((noinline)) void s_dec(const struct pnp_sntrup *P, uint8_t ss[PNP_SNTRUP_SS], const uint8_t *ct,
                                            const uint8_t *sk)
{
    size_t sb = PNP_SNTRUP_SMALL(P), cl = PNP_SNTRUP_CT(P);
    const uint8_t *pk = sk + 2 * sb, *rho = pk + P->pk, *cache = rho + sb;
    small f[PMAX] = {0}, v[PMAX] = {0}, e[PMAX] = {0}, ev[PMAX] = {0}, r[PMAX] = {0};
    fq c[PMAX] = {0}, cf[PMAX] = {0};
    uint8_t cnew[PNP_SNTRUP1277_CT] = {0};
    uint8_t r_enc[(PMAX + 3) / 4] = {0};
    small_decode(P, f, sk);
    small_decode(P, v, sk + sb);
    rounded_decode(P, c, ct);
    /* Decrypt: e = 3 c f in R/3, ev = e / g; r = ev if its weight is w, else (1, ..., 1, 0, ..., 0) */
    rq_mult_small(P, cf, c, f);
    for (int i = 0; i < P->p; i++)
        e[i] = f3(fqf(3 * (int32_t)cf[i], P->q)); /* 3 c f reduced mod q (centered) first, then mod 3 */
    r3_mult(P, ev, e, v);
    int32_t weight = 0;
    for (int i = 0; i < P->p; i++)
        weight += ev[i] & 1;
    int32_t bad = nonzero_mask(weight - P->w);
    for (int i = 0; i < P->w; i++)
        r[i] = (small)(((ev[i] ^ 1) & ~bad) ^ 1);
    for (int i = P->w; i < P->p; i++)
        r[i] = (small)(ev[i] & ~bad);
    hide(P, cnew, r_enc, r, pk, cache);
    /* re-encryption must give C back; otherwise the session key comes from rho, chosen by a mask (2.3.8) */
    uint32_t diff = 0;
    for (size_t i = 0; i < cl; i++)
        diff |= (uint32_t)(ct[i] ^ cnew[i]);
    int32_t mask = nonzero_mask((int32_t)diff); /* -1 if C' != C */
    for (size_t i = 0; i < sb; i++)
        r_enc[i] = (uint8_t)(r_enc[i] ^ (mask & (r_enc[i] ^ rho[i])));
    hash_session(P, ss, 1 + mask, r_enc, ct);
    explicit_bzero(f, sizeof f);
    explicit_bzero(v, sizeof v);
    explicit_bzero(e, sizeof e);
    explicit_bzero(ev, sizeof ev);
    explicit_bzero(r, sizeof r);
    explicit_bzero(cf, sizeof cf);
    explicit_bzero(r_enc, sizeof r_enc);
    explicit_bzero(cnew, sizeof cnew);
}

void pnp_sntrup_dec(const struct pnp_sntrup *P, uint8_t ss[PNP_SNTRUP_SS], const uint8_t *ct, const uint8_t *sk)
{
    s_dec(P, ss, ct, sk);
    scrub_stack();
}

int pnp_sntrup_pk_ok(const struct pnp_sntrup *P, const uint8_t *pk)
{
    fq h[PMAX] = {0};
    uint8_t again[PNP_SNTRUP1277_PK];
    rq_decode(P, h, pk);
    rq_encode(P, again, h);
    return memcmp(again, pk, P->pk) == 0;
}
