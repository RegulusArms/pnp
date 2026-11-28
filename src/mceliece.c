/* Classic McEliece 8192128, written for reading. Parameters: m = 13, n = 8192 (= q, every field element is in the
 * support), t = 128; the field GF(2^13) = GF(2)[z] / (z^13 + z^4 + z^3 + z + 1); the Goppa polynomial g is the
 * minimal polynomial of a random element of GF(2^13)[y] / (y^128 + y^7 + y^2 + y + 1). The scheme:
 *
 *   KeyGen(delta): E = SHAKE256(64 || delta, n/8 + 4q + 2t + 32 bytes) = s || 8192 32-bit values || 128 16-bit
 *     values || next delta. g = the minimal polynomial of the element the 16-bit values give (fail if its degree is
 *     below t). The field ordering: sort the 32-bit values with their indices (fail on a repeated value); pi(i) is
 *     the index of the i-th smallest, alpha_i = pi(i) with its 13 bits reversed. H is the mt x n matrix whose
 *     column i holds alpha_i^j / g(alpha_i) for j < t, each element as m bits; reduce it to [I | T] (fail if the
 *     left mt x mt block isn't invertible). pk = T. On a failure, start again from the next delta.
 *   Encaps: e = a random vector of weight t; C = H e (with H = [I | T]); K = SHAKE256(1 || e || C).
 *   Decaps: decode e from C with the Goppa code's structure (syndrome, Berlekamp-Massey, roots); if it has weight
 *     t and gives C back, K = SHAKE256(1 || e || C), else K = SHAKE256(0 || s || C).
 *
 * Secret-dependent work is done with masks, not branches or secret-indexed memory. A branch is taken only on what
 * is about to be thrown away anyway (a failed key generation attempt, a redrawn error vector), as the reference
 * implementation does. */
#define _GNU_SOURCE
#include "mceliece.h"

#include "keccak.h"

#include <stdlib.h>
#include <string.h>

#define GFBITS 13
#define GFMASK ((1u << GFBITS) - 1)
#define SYS_N 8192
#define SYS_T 128
#define NROWS (SYS_T * GFBITS) /* 1664 */
#define ROW_WORDS (SYS_N / 64) /* 128 */
#define PK_ROW_BYTES ((SYS_N - NROWS) / 8) /* 816 */
#define E_BYTES (SYS_N / 8 + 4 * (1 << GFBITS) + 2 * SYS_T + 32)
#define SK_G 40
#define SK_ALPHA (SK_G + 2 * SYS_T)
#define SK_S (SK_ALPHA + 2 * SYS_N)

typedef uint16_t gf;

/* ---- GF(2^13) ---- */

/* a b: carry-less product (each step adds a shifted copy of a or nothing, by multiplying with one bit of b), then
 * the bits above 12 folded back with z^13 = z^4 + z^3 + z + 1 (0x201b is the whole modulus) */
static gf gf_mul(gf a, gf b)
{
    uint32_t r = 0;
    for (int i = 0; i < GFBITS; i++)
        r ^= (uint32_t)a * (b & (1u << i));
    for (int i = 2 * GFBITS - 2; i >= GFBITS; i--)
        r ^= ((r >> i) & 1) * (0x201bu << (i - GFBITS));
    return (gf)(r & GFMASK);
}

/* a^-1 = a^(2^13 - 2) (and 0 for 0); the exponent is public, so square-and-multiply may branch on its bits */
static gf gf_inv(gf a)
{
    gf r = 1;
    for (int i = GFBITS - 1; i >= 0; i--) {
        r = gf_mul(r, r);
        if ((((1u << GFBITS) - 2) >> i) & 1)
            r = gf_mul(r, a);
    }
    return r;
}

/* 0xffff if a == 0, else 0 */
static gf gf_iszero(gf a)
{
    return (gf)(((uint32_t)a - 1) >> 16);
}

/* f(a) for f of degree t (t + 1 coefficients), Horner's rule */
static gf eval(const gf *f, gf a)
{
    gf r = f[SYS_T];
    for (int i = SYS_T - 1; i >= 0; i--)
        r = gf_mul(r, a) ^ f[i];
    return r;
}

static gf load_gf(const uint8_t *p) { return (gf)((p[0] | p[1] << 8) & GFMASK); }
static void store_gf(uint8_t *p, gf a)
{
    p[0] = (uint8_t)a;
    p[1] = (uint8_t)(a >> 8);
}

static gf bitrev13(gf a)
{
    gf r = 0;
    for (int i = 0; i < GFBITS; i++)
        r |= (gf)(((a >> i) & 1) << (GFBITS - 1 - i));
    return r;
}

/* ---- the Goppa polynomial ---- */

/* out = a b in GF(2^13)[y] / (y^128 + y^7 + y^2 + y + 1) */
static void poly_mul(gf out[SYS_T], const gf a[SYS_T], const gf b[SYS_T])
{
    gf prod[2 * SYS_T - 1];
    memset(prod, 0, sizeof prod);
    for (int i = 0; i < SYS_T; i++)
        for (int j = 0; j < SYS_T; j++)
            prod[i + j] ^= gf_mul(a[i], b[j]);
    for (int i = 2 * SYS_T - 2; i >= SYS_T; i--) { /* y^128 = y^7 + y^2 + y + 1 */
        prod[i - SYS_T + 7] ^= prod[i];
        prod[i - SYS_T + 2] ^= prod[i];
        prod[i - SYS_T + 1] ^= prod[i];
        prod[i - SYS_T] ^= prod[i];
    }
    memcpy(out, prod, SYS_T * sizeof(gf));
}

/* g = the monic minimal polynomial of beta (degree t), found by solving sum_j g_j beta^j = beta^t: column j of the
 * system is beta^j. -1 if beta^0..beta^(t-1) are dependent (its degree is lower). Gauss-Jordan elimination; a
 * missing pivot is filled from the rows below with masks. */
static int minimal_poly(gf g[SYS_T], const gf beta[SYS_T], gf a[SYS_T][SYS_T + 1])
{
    gf pw[SYS_T]; /* a[row r][column j]: coefficient r of beta^j */
    int ok = 1;
    memset(pw, 0, sizeof pw);
    pw[0] = 1;
    for (int j = 0; j <= SYS_T; j++) {
        for (int r = 0; r < SYS_T; r++)
            a[r][j] = pw[r];
        poly_mul(pw, pw, beta);
    }
    for (int j = 0; j < SYS_T && ok; j++) {
        for (int k = j + 1; k < SYS_T; k++) {
            gf mask = gf_iszero(a[j][j]);
            for (int c = j; c <= SYS_T; c++)
                a[j][c] ^= a[k][c] & mask;
        }
        if (a[j][j] == 0) { /* this attempt is thrown away: the branch reveals nothing kept */
            ok = 0;
            break;
        }
        gf inv = gf_inv(a[j][j]);
        for (int c = j; c <= SYS_T; c++)
            a[j][c] = gf_mul(a[j][c], inv);
        for (int k = 0; k < SYS_T; k++)
            if (k != j) {
                gf f = a[k][j];
                for (int c = j; c <= SYS_T; c++)
                    a[k][c] ^= gf_mul(a[j][c], f);
            }
    }
    for (int r = 0; r < SYS_T; r++)
        g[r] = a[r][SYS_T];
    explicit_bzero(pw, sizeof pw);
    return ok ? 0 : -1;
}

/* ---- the field ordering ---- */

/* sorts x[0..n) ascending (n a power of two), every value below 2^63: Batcher's bitonic network, whose sequence
 * of comparisons doesn't depend on the data; each compare-exchange is masked (b - a has its top bit set exactly
 * when a > b, as both are below 2^63) */
static void ct_sort(uint64_t *x, size_t n)
{
    for (size_t k = 2; k <= n; k <<= 1)
        for (size_t j = k >> 1; j > 0; j >>= 1)
            for (size_t i = 0; i < n; i++) {
                size_t l = i ^ j;
                if (l <= i)
                    continue;
                uint64_t a = x[i], b = x[l];
                uint64_t swap = 0 - ((b - a) >> 63); /* a > b */
                if (i & k)
                    swap = ~swap; /* this half sorts descending: swap when a < b... */
                swap &= 0 - (uint64_t)(a != b); /* ...but never for equal values */
                uint64_t d = (a ^ b) & swap;
                x[i] = a ^ d;
                x[l] = b ^ d;
            }
}

/* alpha from the 8192 32-bit values: -1 if two values are equal */
static int field_ordering(gf alpha[SYS_N], const uint8_t *vals, uint64_t buf[1 << GFBITS])
{
    int ret = 0;
    for (uint64_t i = 0; i < (1u << GFBITS); i++) {
        const uint8_t *p = vals + 4 * i;
        uint64_t v = (uint64_t)p[0] | (uint64_t)p[1] << 8 | (uint64_t)p[2] << 16 | (uint64_t)p[3] << 24;
        buf[i] = v << 31 | i;
    }
    ct_sort(buf, 1u << GFBITS);
    for (size_t i = 1; i < (1u << GFBITS); i++)
        if ((buf[i - 1] >> 31) == (buf[i] >> 31)) /* this attempt is thrown away */
            ret = -1;
    for (size_t i = 0; i < SYS_N; i++)
        alpha[i] = bitrev13((gf)(buf[i] & GFMASK));
    return ret;
}

/* ---- the public key ---- */

/* pk = T from H = [I | T] for g and alpha; -1 if H's left block isn't invertible. mat: NROWS x ROW_WORDS. */
static int public_key(uint8_t *pk, uint64_t *mat, gf v[SYS_N], const gf g[SYS_T + 1], const gf alpha[SYS_N])
{
    for (int j = 0; j < SYS_N; j++)
        v[j] = gf_inv(eval(g, alpha[j])); /* 1 / g(alpha_j); g is irreducible, so never 0 */
    memset(mat, 0, sizeof(uint64_t) * NROWS * ROW_WORDS);
    for (int i = 0; i < SYS_T; i++) { /* rows i m .. i m + 12: the bits of alpha_j^i / g(alpha_j) */
        for (int j = 0; j < SYS_N; j++) {
            for (int k = 0; k < GFBITS; k++)
                mat[(size_t)(i * GFBITS + k) * ROW_WORDS + j / 64] |= (uint64_t)((v[j] >> k) & 1) << (j % 64);
            v[j] = gf_mul(v[j], alpha[j]);
        }
    }
    /* Gauss-Jordan to [I | T]. Rows other than r are zero in columns < r, so only words from r's onwards change. */
    int ok = 1;
    for (int r = 0; r < NROWS && ok; r++) {
        uint64_t *row = mat + (size_t)r * ROW_WORDS;
        int w = r / 64, b = r % 64;
        for (int k = r + 1; k < NROWS; k++) { /* no pivot yet: add rows below that have the bit */
            const uint64_t *rk = mat + (size_t)k * ROW_WORDS;
            uint64_t mask = 0 - (((~row[w] & rk[w]) >> b) & 1);
            for (int c = w; c < ROW_WORDS; c++)
                row[c] ^= rk[c] & mask;
        }
        if (!((row[w] >> b) & 1)) { /* not invertible: this attempt is thrown away */
            ok = 0;
            break;
        }
        for (int k = 0; k < NROWS; k++) {
            if (k == r)
                continue;
            uint64_t *rk = mat + (size_t)k * ROW_WORDS;
            uint64_t mask = 0 - ((rk[w] >> b) & 1);
            for (int c = w; c < ROW_WORDS; c++)
                rk[c] ^= row[c] & mask;
        }
    }
    if (ok) /* row r of T: columns NROWS.., little-endian bytes (column j is bit j % 8 of byte j / 8) */
        for (int r = 0; r < NROWS; r++)
            for (int c = 0; c < PK_ROW_BYTES; c++)
                pk[(size_t)r * PK_ROW_BYTES + c] =
                    (uint8_t)(mat[(size_t)r * ROW_WORDS + NROWS / 64 + c / 8] >> (8 * (c % 8)));
    return ok ? 0 : -1;
}

/* key generation's working memory, about 1.9 MB, on the heap (and wiped) rather than on the stack */
struct keygen_ws {
    uint64_t mat[NROWS * ROW_WORDS];
    uint64_t sortbuf[1 << GFBITS];
    gf alpha[SYS_N], v[SYS_N];
    gf a[SYS_T][SYS_T + 1];
    uint8_t e[E_BYTES];
};

int pnp_mce_keygen(uint8_t *pk, uint8_t sk[PNP_MCE_SK], const uint8_t seed[PNP_MCE_SEED])
{
    struct keygen_ws *ws = malloc(sizeof *ws);
    if (!ws)
        return -1;
    uint8_t in[33];
    gf beta[SYS_T], g[SYS_T + 1];
    in[0] = 64;
    memcpy(in + 1, seed, 32);
    /* about 29% of attempts succeed (the left block is invertible), so 100 failures in a row has probability about
     * 0.71^100 = 10^-15: reaching the cap means the code is broken, and it fails instead of looping forever */
    int ret = -1;
    for (int attempt = 0; attempt < 100; attempt++) {
        pnp_shake256(ws->e, E_BYTES, in, sizeof in);
        memcpy(sk, in + 1, 32);                    /* the delta this attempt used */
        memcpy(in + 1, ws->e + E_BYTES - 32, 32);  /* the next attempt's */
        const uint8_t *s = ws->e, *vals = s + SYS_N / 8, *betab = vals + 4 * (1 << GFBITS);
        for (int i = 0; i < SYS_T; i++)
            beta[i] = load_gf(betab + 2 * i);
        if (minimal_poly(g, beta, ws->a))
            continue;
        g[SYS_T] = 1;
        if (field_ordering(ws->alpha, vals, ws->sortbuf) || public_key(pk, ws->mat, ws->v, g, ws->alpha))
            continue;
        /* c: the specification's pivot record, all ones (2^32 - 1, 8 bytes little-endian) for the non-f variant */
        memcpy(sk + 32, "\xff\xff\xff\xff\0\0\0\0", 8);
        for (int i = 0; i < SYS_T; i++)
            store_gf(sk + SK_G + 2 * i, g[i]);
        for (int i = 0; i < SYS_N; i++)
            store_gf(sk + SK_ALPHA + 2 * i, ws->alpha[i]);
        memcpy(sk + SK_S, s, SYS_N / 8);
        ret = 0;
        break;
    }
    explicit_bzero(ws, sizeof *ws);
    free(ws);
    explicit_bzero(in, sizeof in);
    explicit_bzero(beta, sizeof beta);
    explicit_bzero(g, sizeof g);
    return ret;
}

/* ---- encapsulation ---- */

/* e: weight t, from t random 13-bit positions, redrawn while any two are equal */
static void fixed_weight(uint8_t e[SYS_N / 8], pnp_mce_rnd rnd, void *ctx)
{
    uint8_t bytes[2 * SYS_T];
    gf ind[SYS_T];
    for (;;) {
        rnd(ctx, bytes, sizeof bytes);
        for (int i = 0; i < SYS_T; i++)
            ind[i] = load_gf(bytes + 2 * i);
        uint32_t eq = 0;
        for (int i = 1; i < SYS_T; i++)
            for (int j = 0; j < i; j++)
                eq |= gf_iszero(ind[i] ^ ind[j]);
        if (!eq) /* a repeat means this draw is thrown away */
            break;
    }
    for (int i = 0; i < SYS_N / 8; i++) { /* set each position's bit, touching every byte for every position */
        uint8_t b = 0;
        for (int j = 0; j < SYS_T; j++) {
            uint8_t same = (uint8_t)gf_iszero((gf)(i ^ (ind[j] >> 3)));
            b |= (uint8_t)(1u << (ind[j] & 7)) & same;
        }
        e[i] = b;
    }
    explicit_bzero(bytes, sizeof bytes);
    explicit_bzero(ind, sizeof ind);
}

/* the session key: SHAKE256(b || v || c), v = e or s */
static void session_key(uint8_t ss[PNP_MCE_SS], uint8_t b, const uint8_t v[SYS_N / 8], const uint8_t c[PNP_MCE_CT])
{
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, &b, 1);
    pnp_keccak_absorb(&s, v, SYS_N / 8);
    pnp_keccak_absorb(&s, c, PNP_MCE_CT);
    pnp_keccak_squeeze(&s, ss, PNP_MCE_SS);
    pnp_keccak_wipe(&s);
}

int pnp_mce_encaps(uint8_t ct[PNP_MCE_CT], uint8_t ss[PNP_MCE_SS], const uint8_t *pk, pnp_mce_rnd rnd, void *ctx)
{
    uint8_t e[SYS_N / 8];
    fixed_weight(e, rnd, ctx);
    /* C = [I | T] e: bit r is e_r plus the parity of T's row r against e's last n - mt bits */
    memset(ct, 0, PNP_MCE_CT);
    for (int r = 0; r < NROWS; r++) {
        const uint8_t *row = pk + (size_t)r * PK_ROW_BYTES;
        uint8_t b = (uint8_t)((e[r / 8] >> (r % 8)) & 1); /* the identity part: bit r of e */
        for (int c = 0; c < PK_ROW_BYTES; c++)
            b ^= row[c] & e[NROWS / 8 + c];
        b ^= b >> 4;
        b ^= b >> 2;
        b ^= b >> 1;
        ct[r / 8] |= (uint8_t)((b & 1) << (r % 8));
    }
    session_key(ss, 1, e, ct);
    explicit_bzero(e, sizeof e);
    return 0;
}

/* ---- decapsulation ---- */

/* the 2t syndrome values of r (n bits) for the code with g^2: out_j = sum_i r_i alpha_i^j / g(alpha_i)^2 */
static void syndrome(gf out[2 * SYS_T], const gf g[SYS_T + 1], const gf *alpha, const uint8_t r[SYS_N / 8])
{
    memset(out, 0, 2 * SYS_T * sizeof(gf));
    for (int i = 0; i < SYS_N; i++) {
        gf bit = (gf)(0 - ((r[i / 8] >> (i % 8)) & 1)); /* 0xffff or 0 */
        gf ge = eval(g, alpha[i]);
        gf v = gf_inv(gf_mul(ge, ge)) & bit;
        for (int j = 0; j < 2 * SYS_T; j++) {
            out[j] ^= v;
            v = gf_mul(v, alpha[i]);
        }
    }
}

/* Berlekamp-Massey: the shortest linear recurrence C (C_0 = 1, length L) of the 2t syndromes, with every update
 * done under masks; returned reversed, out(x) = x^t C(1/x), so the error positions are its roots alpha_i */
static void berlekamp_massey(gf out[SYS_T + 1], const gf s[2 * SYS_T])
{
    gf c[SYS_T + 1], b[SYS_T + 1], t[SYS_T + 1], bb = 1;
    uint16_t len = 0;
    memset(c, 0, sizeof c);
    memset(b, 0, sizeof b);
    c[0] = 1;
    b[1] = 1; /* B kept multiplied by x, ready for the next step */
    for (uint16_t n = 0; n < 2 * SYS_T; n++) {
        gf d = 0; /* the discrepancy */
        for (int i = 0; i <= SYS_T && i <= n; i++)
            d ^= gf_mul(c[i], s[n - i]);
        uint16_t d_nonzero = (uint16_t)~gf_iszero(d);
        uint16_t grow = (uint16_t)((((uint16_t)(n - 2 * len)) >> 15) - 1) & d_nonzero; /* d != 0 and 2L <= n */
        gf f = gf_mul(gf_inv(bb), d);
        memcpy(t, c, sizeof c);
        for (int i = 0; i <= SYS_T; i++)
            c[i] ^= gf_mul(f, b[i]) & d_nonzero;
        len = (uint16_t)((len & ~grow) | ((n + 1 - len) & grow));
        for (int i = 0; i <= SYS_T; i++)
            b[i] = (gf)((b[i] & ~grow) | (t[i] & grow));
        bb = (gf)((bb & ~grow) | (d & grow));
        memmove(b + 1, b, SYS_T * sizeof(gf));
        b[0] = 0;
    }
    for (int i = 0; i <= SYS_T; i++)
        out[i] = c[SYS_T - i];
    explicit_bzero(c, sizeof c);
    explicit_bzero(b, sizeof b);
    explicit_bzero(t, sizeof t);
}

int pnp_mce_decaps(uint8_t ss[PNP_MCE_SS], const uint8_t ct[PNP_MCE_CT], const uint8_t sk[PNP_MCE_SK])
{
    gf alpha[SYS_N]; /* 16 KB */
    gf g[SYS_T + 1], s1[2 * SYS_T], s2[2 * SYS_T], loc[SYS_T + 1];
    uint8_t r[SYS_N / 8], e[SYS_N / 8], v[SYS_N / 8];
    const uint8_t *s = sk + SK_S;
    for (int i = 0; i < SYS_T; i++)
        g[i] = load_gf(sk + SK_G + 2 * i);
    g[SYS_T] = 1;
    for (int i = 0; i < SYS_N; i++)
        alpha[i] = load_gf(sk + SK_ALPHA + 2 * i);

    memset(r, 0, sizeof r); /* the received word: C, then zeros */
    memcpy(r, ct, PNP_MCE_CT);
    syndrome(s1, g, alpha, r);
    berlekamp_massey(loc, s1);
    uint16_t w = 0;
    memset(e, 0, sizeof e);
    for (int i = 0; i < SYS_N; i++) {
        gf root = gf_iszero(eval(loc, alpha[i])) & 1;
        e[i / 8] |= (uint8_t)(root << (i % 8));
        w = (uint16_t)(w + root);
    }
    /* accept only weight t with the same syndrome; then ok = 0xff, else 0 */
    syndrome(s2, g, alpha, e);
    uint16_t diff = (uint16_t)(w ^ SYS_T);
    for (int i = 0; i < 2 * SYS_T; i++)
        diff |= s1[i] ^ s2[i];
    uint8_t ok = (uint8_t)gf_iszero(diff);
    for (int i = 0; i < SYS_N / 8; i++)
        v[i] = (uint8_t)((e[i] & ok) | (s[i] & ~ok));
    session_key(ss, ok & 1, v, ct);

    explicit_bzero(alpha, sizeof alpha);
    explicit_bzero(g, sizeof g);
    explicit_bzero(s1, sizeof s1);
    explicit_bzero(s2, sizeof s2);
    explicit_bzero(loc, sizeof loc);
    explicit_bzero(e, sizeof e);
    explicit_bzero(v, sizeof v);
    return 0;
}
