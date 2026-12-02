/* Curve25519: X25519 and Ed25519 (c25519.h). Hand-written, libc only, C11 (no __int128).
 *
 * Field elements mod p = 2^255 - 19 are 16 signed 64-bit limbs of 16 bits each (radix 2^16), the representation
 * TweetNaCl uses (Bernstein, van Gastel, Janssen, Lange, Schwabe, Smetsers; docs/research.md). It is slower than
 * radix 2^25.5 or 2^51 but small enough to check by hand, and every operation runs the same instructions whatever
 * the values: carries are floor divisions by 2^16 (exact, no shifts of negative numbers), the final reduction
 * subtracts p twice and keeps each result by mask, and every swap (the X25519 ladder, Ed25519's scalar
 * multiplication) is by mask (fe_cswap). Scalars mod L are reduced a bit at a time with a masked conditional
 * subtraction (sc_condsub). tests/run.sh checks those two compile to no conditional jumps (docs/constant-time.md);
 * the loops elsewhere run over fixed, public counts.
 *
 * Verification works on public data only (signatures, public keys, messages) and returns early on a bad
 * encoding. */
#define _GNU_SOURCE
#include "c25519.h"

#include "sha512.h"

#include <string.h>

typedef int64_t fe[16];
typedef fe pt[4]; /* Ed25519 points in extended coordinates: X, Y, Z, T with x = X/Z, y = Y/Z, xy = T/Z */

static void fe_set(fe o, uint32_t v)
{
    memset(o, 0, sizeof(fe));
    o[0] = v & 0xffff;
    o[1] = v >> 16;
}

static void fe_copy(fe o, const fe a) { memcpy(o, a, sizeof(fe)); }

/* each limb brought into [0, 2^16), the carry out of the top limb folded back in as 38 (2^256 = 38 mod p) */
static void fe_carry(fe o)
{
    for (int i = 0; i < 16; i++) {
        int64_t c = (o[i] - (o[i] & 0xffff)) / 65536; /* floor(o[i] / 2^16), exactly */
        o[i] &= 0xffff;
        if (i < 15)
            o[i + 1] += c;
        else
            o[0] += 38 * c;
    }
}

static void fe_add(fe o, const fe a, const fe b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] + b[i];
}

static void fe_sub(fe o, const fe a, const fe b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] - b[i];
}

/* limbs below 2^18 in size on input (sums and differences of carried values): every product sum fits in 64 bits */
static void fe_mul(fe o, const fe a, const fe b)
{
    int64_t t[31];
    memset(t, 0, sizeof t);
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    memcpy(o, t, sizeof(fe));
    explicit_bzero(t, sizeof t); /* products of secrets, in signing and in the ladder */
    fe_carry(o);
    fe_carry(o);
}

static void fe_sq(fe o, const fe a) { fe_mul(o, a, a); }

/* swaps p and q when b is 1, leaves them when b is 0, by mask: the same instructions either way */
#define CSW(i)                                                                                                     \
    do {                                                                                                           \
        int64_t t_ = m & (p[i] ^ q[i]);                                                                            \
        p[i] ^= t_;                                                                                                \
        q[i] ^= t_;                                                                                                \
    } while (0)
__attribute__((noinline)) static void fe_cswap(fe p, fe q, int64_t b)
{
    int64_t m = -b;
    CSW(0); CSW(1); CSW(2); CSW(3); CSW(4); CSW(5); CSW(6); CSW(7);
    CSW(8); CSW(9); CSW(10); CSW(11); CSW(12); CSW(13); CSW(14); CSW(15);
}

/* the canonical 32 bytes (little-endian, value below p): three carries, then p subtracted twice, each result kept
 * by mask only if it didn't go negative */
static void fe_pack(uint8_t o[32], const fe n)
{
    fe t, m;
    fe_copy(t, n);
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - (int64_t)(((uint64_t)m[i - 1] >> 16) & 1); /* borrow: bit 16 of a negative */
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - (int64_t)(((uint64_t)m[14] >> 16) & 1);
        int64_t b = (int64_t)(((uint64_t)m[15] >> 16) & 1); /* 1: t < p, keep t */
        m[14] &= 0xffff;
        fe_cswap(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
    explicit_bzero(t, sizeof t);
    explicit_bzero(m, sizeof m);
}

/* 32 bytes, the top bit ignored (RFC 7748 5, RFC 8032 5.1.3 take it apart before this) */
static void fe_unpack(fe o, const uint8_t n[32])
{
    for (int i = 0; i < 16; i++)
        o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

/* public values only (these compare encodings) */
static int fe_iszero(const fe a)
{
    uint8_t b[32], acc = 0;
    fe_pack(b, a);
    for (int i = 0; i < 32; i++)
        acc |= b[i];
    return acc == 0;
}
static int fe_eq(const fe a, const fe b)
{
    uint8_t x[32], y[32];
    fe_pack(x, a);
    fe_pack(y, b);
    return memcmp(x, y, 32) == 0;
}
static int fe_parity(const fe a)
{
    uint8_t b[32];
    fe_pack(b, a);
    return b[0] & 1;
}

/* i^(p-2) = 1/i: p - 2 = 2^255 - 21 has every bit from 254 down set except bits 4 and 2 */
static void fe_inv(fe o, const fe i)
{
    fe c;
    fe_copy(c, i);
    for (int a = 253; a >= 0; a--) {
        fe_sq(c, c);
        if (a != 2 && a != 4)
            fe_mul(c, c, i);
    }
    fe_copy(o, c);
    explicit_bzero(c, sizeof c);
}

/* i^((p-5)/8) (RFC 8032 5.1.3's square root): (p-5)/8 = 2^252 - 3, every bit from 251 down set except bit 1 */
static void fe_pow2523(fe o, const fe i)
{
    fe c;
    fe_copy(c, i);
    for (int a = 250; a >= 0; a--) {
        fe_sq(c, c);
        if (a != 1)
            fe_mul(c, c, i);
    }
    fe_copy(o, c);
    explicit_bzero(c, sizeof c);
}

/* ---- X25519 (RFC 7748 section 5) */

int pnp_x25519(uint8_t out[32], const uint8_t k[32], const uint8_t u[32])
{
    static const fe a24 = {0xdb41, 1}; /* (486662 - 2) / 4 = 121665 */
    uint8_t z[32], acc = 0;
    fe x1, x2, z2, x3, z3, a, b, c, d, e, aa, bb, da, cb;
    memcpy(z, k, 32);
    z[0] &= 248; /* clamping: a multiple of the cofactor 8, bit 254 set */
    z[31] = (z[31] & 127) | 64;
    fe_unpack(x1, u);
    fe_set(x2, 1);
    fe_set(z2, 0);
    fe_copy(x3, x1);
    fe_set(z3, 1);
    int64_t swap = 0;
    for (int t = 254; t >= 0; t--) { /* the Montgomery ladder */
        int64_t kt = (z[t >> 3] >> (t & 7)) & 1;
        swap ^= kt;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = kt;
        fe_add(a, x2, z2);
        fe_sq(aa, a);
        fe_sub(b, x2, z2);
        fe_sq(bb, b);
        fe_sub(e, aa, bb);
        fe_add(c, x3, z3);
        fe_sub(d, x3, z3);
        fe_mul(da, d, a);
        fe_mul(cb, c, b);
        fe_add(x3, da, cb);
        fe_sq(x3, x3);
        fe_sub(z3, da, cb);
        fe_sq(z3, z3);
        fe_mul(z3, z3, x1);
        fe_mul(x2, aa, bb);
        fe_mul(z2, e, a24);
        fe_add(z2, z2, aa);
        fe_mul(z2, z2, e);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    fe_inv(z2, z2);
    fe_mul(x2, x2, z2);
    fe_pack(out, x2);
    for (int i = 0; i < 32; i++)
        acc |= out[i];
    explicit_bzero(z, sizeof z);
    explicit_bzero(x2, sizeof x2), explicit_bzero(z2, sizeof z2), explicit_bzero(x3, sizeof x3);
    explicit_bzero(z3, sizeof z3), explicit_bzero(a, sizeof a), explicit_bzero(b, sizeof b);
    explicit_bzero(aa, sizeof aa), explicit_bzero(bb, sizeof bb), explicit_bzero(e, sizeof e);
    explicit_bzero(c, sizeof c), explicit_bzero(d, sizeof d), explicit_bzero(da, sizeof da);
    explicit_bzero(cb, sizeof cb);
    return acc ? 0 : -1;
}

void pnp_x25519_base(uint8_t pub[32], const uint8_t k[32])
{
    static const uint8_t nine[32] = {9};
    pnp_x25519(pub, k, nine); /* 9 generates a subgroup of prime order: never zero for a clamped k */
}

int pnp_x25519_low_order(const uint8_t u[32])
{
    static const uint8_t k[32] = {1}; /* any scalar: clamping makes it a multiple of 8, which kills low order */
    uint8_t out[32];
    return pnp_x25519(out, k, u) < 0;
}

/* ---- Ed25519 (RFC 8032 section 5.1) */

static fe D, D2, SQRTM1; /* d = -121665/121666, 2d, sqrt(-1) */
static pt BASE;
static int ready;

/* p += q: the complete addition for a = -1 twisted Edwards curves (Hisil, Wong, Carter, Dawson 2008, as RFC 8032
 * 5.1.4 gives it); works for doubling too (p and q the same) */
static void pt_add(pt p, pt q)
{
    fe a, b, c, d, t, e, f, g, h;
    fe_sub(a, p[1], p[0]);
    fe_sub(t, q[1], q[0]);
    fe_mul(a, a, t);
    fe_add(b, p[0], p[1]);
    fe_add(t, q[0], q[1]);
    fe_mul(b, b, t);
    fe_mul(c, p[3], q[3]);
    fe_mul(c, c, D2);
    fe_mul(d, p[2], q[2]);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(p[0], e, f);
    fe_mul(p[1], h, g);
    fe_mul(p[2], g, f);
    fe_mul(p[3], e, h);
    explicit_bzero(a, sizeof a), explicit_bzero(b, sizeof b), explicit_bzero(c, sizeof c);
    explicit_bzero(d, sizeof d), explicit_bzero(t, sizeof t), explicit_bzero(e, sizeof e);
    explicit_bzero(f, sizeof f), explicit_bzero(g, sizeof g), explicit_bzero(h, sizeof h);
}

static void pt_cswap(pt p, pt q, int64_t b)
{
    for (int i = 0; i < 4; i++)
        fe_cswap(p[i], q[i], b);
}

static void pt_zero(pt p)
{
    fe_set(p[0], 0);
    fe_set(p[1], 1);
    fe_set(p[2], 1);
    fe_set(p[3], 0);
}

/* p = [s]q: 256 steps, each an addition and a doubling with the operands swapped by mask on the scalar's bit, so
 * the same work is done for every scalar */
static void pt_mul(pt p, pt q_in, const uint8_t s[32])
{
    pt q;
    memcpy(q, q_in, sizeof q);
    pt_zero(p);
    for (int i = 255; i >= 0; i--) {
        int64_t b = (s[i / 8] >> (i & 7)) & 1;
        pt_cswap(p, q, b);
        pt_add(q, p);
        pt_add(p, p);
        pt_cswap(p, q, b);
    }
    explicit_bzero(q, sizeof q);
}

static void pt_pack(uint8_t r[32], pt p)
{
    fe tx, ty, zi;
    fe_inv(zi, p[2]);
    fe_mul(tx, p[0], zi);
    fe_mul(ty, p[1], zi);
    fe_pack(r, ty);
    r[31] ^= (uint8_t)(fe_parity(tx) << 7);
    explicit_bzero(tx, sizeof tx), explicit_bzero(ty, sizeof ty), explicit_bzero(zi, sizeof zi);
}

/* RFC 8032 5.1.3, strictly: y must be below p (its encoding canonical), x must exist, and x = 0 with the sign bit
 * set is refused. 0, or -1. Public data only. */
static int pt_decode(pt r, const uint8_t s[32])
{
    uint8_t chk[32];
    fe t, num, den, den2, den4, den6, vx2;
    int sign = s[31] >> 7;
    fe_unpack(r[1], s);
    fe_pack(chk, r[1]);
    chk[31] |= (uint8_t)(s[31] & 0x80);
    if (memcmp(chk, s, 32))
        return -1; /* y >= p */
    fe_set(r[2], 1);
    fe_sq(num, r[1]);
    fe_mul(den, num, D);
    fe_sub(num, num, r[2]); /* u = y^2 - 1 */
    fe_add(den, r[2], den); /* v = d y^2 + 1 */
    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, num);
    fe_mul(t, t, den); /* u v^7 */
    fe_pow2523(t, t);
    fe_mul(t, t, num);
    fe_mul(t, t, den);
    fe_mul(t, t, den);
    fe_mul(r[0], t, den); /* x = u v^3 (u v^7)^((p-5)/8) */
    fe_sq(vx2, r[0]);
    fe_mul(vx2, vx2, den);
    if (!fe_eq(vx2, num)) {
        fe_add(t, vx2, num);
        if (!fe_iszero(t))
            return -1; /* v x^2 is neither u nor -u: no square root, not a point */
        fe_mul(r[0], r[0], SQRTM1);
    }
    if (fe_iszero(r[0]) && sign)
        return -1;
    if (fe_parity(r[0]) != sign) {
        fe zero;
        fe_set(zero, 0);
        fe_sub(r[0], zero, r[0]);
    }
    fe_mul(r[3], r[0], r[1]);
    return 0;
}

static void consts(void)
{
    if (ready)
        return;
    static const uint8_t base[32] = {0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
                                     0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
                                     0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66}; /* y = 4/5 */
    fe t, c, zero, two;
    fe_set(zero, 0);
    fe_set(t, 121666);
    fe_inv(t, t);
    fe_set(c, 121665);
    fe_sub(c, zero, c);
    fe_mul(D, c, t);
    fe_add(D2, D, D);
    /* sqrt(-1) = 2^((p-1)/4) (RFC 8032 5.1): (p-1)/4 = 2^253 - 5, every bit from 252 down set except bit 2 */
    fe_set(two, 2);
    fe_copy(SQRTM1, two);
    for (int a = 251; a >= 0; a--) {
        fe_sq(SQRTM1, SQRTM1);
        if (a != 2)
            fe_mul(SQRTM1, SQRTM1, two);
    }
    pt_decode(BASE, base);
    ready = 1;
}

/* ---- scalars mod L = 2^252 + 27742317777372353535851937790883648493, as 8 little-endian 32-bit words */

static const uint32_t LW[8] = {0x5cf5d3ed, 0x5812631a, 0xa2f79cd6, 0x14def9de, 0, 0, 0, 0x10000000};

/* r -= L if r >= L, by mask (eight plain variables rather than an array: no stack canary, so no branch at all) */
#define SUBW(j)                                                                                                    \
    uint32_t t##j;                                                                                                 \
    do {                                                                                                           \
        uint64_t d_ = (uint64_t)r[j] - LW[j] - bw;                                                                 \
        t##j = (uint32_t)d_;                                                                                       \
        bw = d_ >> 63;                                                                                             \
    } while (0)
#define SELW(j) (r[j] = (t##j & mk) | (r[j] & ~mk))
__attribute__((noinline)) static void sc_condsub(uint32_t r[8])
{
    uint64_t bw = 0;
    SUBW(0);
    SUBW(1);
    SUBW(2);
    SUBW(3);
    SUBW(4);
    SUBW(5);
    SUBW(6);
    SUBW(7);
    uint32_t mk = (uint32_t)bw - 1u; /* no borrow: r >= L, take r - L */
    SELW(0), SELW(1), SELW(2), SELW(3), SELW(4), SELW(5), SELW(6), SELW(7);
}

/* the n-byte little-endian number in, mod L, a bit at a time from the top: r = 2r + bit, then r -= L if r >= L
 * (r stays below L < 2^253, so 2r + 1 fits in 256 bits) */
static void sc_reduce(uint8_t out[32], const uint8_t *in, size_t n)
{
    uint32_t r[8] = {0};
    for (size_t i = n * 8; i-- > 0;) {
        uint32_t c = (in[i / 8] >> (i & 7)) & 1;
        for (int j = 0; j < 8; j++) {
            uint32_t top = r[j] >> 31;
            r[j] = r[j] << 1 | c;
            c = top;
        }
        sc_condsub(r);
    }
    for (int j = 0; j < 8; j++)
        for (int b = 0; b < 4; b++)
            out[4 * j + b] = (uint8_t)(r[j] >> (8 * b));
    explicit_bzero(r, sizeof r);
}

/* out = a b + c mod L (a, c below L; b below 2^255): the 512-bit product and sum, then reduced */
static void sc_muladd(uint8_t out[32], const uint8_t a[32], const uint8_t b[32], const uint8_t c[32])
{
    uint32_t aw[8], bw[8], prod[16] = {0};
    uint8_t wide[64];
    for (int j = 0; j < 8; j++) {
        aw[j] = (uint32_t)a[4 * j] | (uint32_t)a[4 * j + 1] << 8 | (uint32_t)a[4 * j + 2] << 16 |
                (uint32_t)a[4 * j + 3] << 24;
        bw[j] = (uint32_t)b[4 * j] | (uint32_t)b[4 * j + 1] << 8 | (uint32_t)b[4 * j + 2] << 16 |
                (uint32_t)b[4 * j + 3] << 24;
        prod[j] = (uint32_t)c[4 * j] | (uint32_t)c[4 * j + 1] << 8 | (uint32_t)c[4 * j + 2] << 16 |
                  (uint32_t)c[4 * j + 3] << 24;
    }
    for (int i = 0; i < 8; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 8; j++) {
            uint64_t t = (uint64_t)aw[i] * bw[j] + prod[i + j] + carry; /* at most 2^64 - 1 */
            prod[i + j] = (uint32_t)t;
            carry = t >> 32;
        }
        for (int k = i + 8; k < 16; k++) { /* c's words sit in the low half: the carry may run on */
            uint64_t t = (uint64_t)prod[k] + carry;
            prod[k] = (uint32_t)t;
            carry = t >> 32;
        }
    }
    for (int j = 0; j < 16; j++)
        for (int k = 0; k < 4; k++)
            wide[4 * j + k] = (uint8_t)(prod[j] >> (8 * k));
    sc_reduce(out, wide, 64);
    explicit_bzero(aw, sizeof aw), explicit_bzero(bw, sizeof bw);
    explicit_bzero(prod, sizeof prod), explicit_bzero(wide, sizeof wide);
}

/* public data: s < L */
static int sc_below_l(const uint8_t s[32])
{
    for (int j = 7; j >= 0; j--) {
        uint32_t w = (uint32_t)s[4 * j] | (uint32_t)s[4 * j + 1] << 8 | (uint32_t)s[4 * j + 2] << 16 |
                     (uint32_t)s[4 * j + 3] << 24;
        if (w != LW[j])
            return w < LW[j];
    }
    return 0;
}

/* the secret scalar a (clamped) and the prefix, from the seed (RFC 8032 5.1.5) */
static void expand(uint8_t h[64], const uint8_t seed[32])
{
    pnp_sha512(h, seed, 32);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
}

/* What the wipes above can't reach: values the compiler keeps in registers and spills to the stack (SHA-512's working
 * variables, a carry, a loop's sum). Signing and making a public key each run in a function of their own (noinline),
 * which with the helpers it calls goes down about 4 KiB; their public entry points then call this, which zeroes 16 KiB
 * from just below them, so nothing left there outlives the call (tests/test_pq.c compares the stack after
 * signatures with two keys). */
static __attribute__((noinline)) void scrub_stack(void)
{
    uint8_t z[16384];
    explicit_bzero(z, sizeof z);
    __asm__ __volatile__("" : : "r"(z) : "memory"); /* z is used: the wipe is kept */
}

static __attribute__((noinline)) void ed_pub(uint8_t pk[32], const uint8_t seed[32])
{
    uint8_t h[64];
    pt a;
    consts();
    expand(h, seed);
    pt_mul(a, BASE, h);
    pt_pack(pk, a);
    explicit_bzero(h, sizeof h);
    explicit_bzero(a, sizeof a);
}

void pnp_ed25519_pub(uint8_t pk[32], const uint8_t seed[32])
{
    ed_pub(pk, seed);
    scrub_stack();
}

static __attribute__((noinline)) void ed_sign(uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t seed[32])
{
    uint8_t h[64], pk[32], rh[64], r[32], kh[64], k[32];
    struct pnp_sha512 s;
    pt rp;
    consts();
    expand(h, seed);
    pt_mul(rp, BASE, h);
    pt_pack(pk, rp);
    pnp_sha512_init(&s); /* r = SHA-512(prefix || M) mod L */
    pnp_sha512_update(&s, h + 32, 32);
    pnp_sha512_update(&s, m, n);
    pnp_sha512_final(&s, rh);
    sc_reduce(r, rh, 64);
    pt_mul(rp, BASE, r); /* R = [r]B */
    pt_pack(sig, rp);
    pnp_sha512_init(&s); /* k = SHA-512(R || A || M) mod L */
    pnp_sha512_update(&s, sig, 32);
    pnp_sha512_update(&s, pk, 32);
    pnp_sha512_update(&s, m, n);
    pnp_sha512_final(&s, kh);
    sc_reduce(k, kh, 64);
    sc_muladd(sig + 32, k, h, r); /* S = k a + r mod L */
    /* everything here came from the key (the public key, R and k too: they'd tell one signer's leftovers apart) */
    explicit_bzero(h, sizeof h), explicit_bzero(rh, sizeof rh), explicit_bzero(r, sizeof r);
    explicit_bzero(rp, sizeof rp), explicit_bzero(pk, sizeof pk), explicit_bzero(kh, sizeof kh);
    explicit_bzero(k, sizeof k), explicit_bzero(&s, sizeof s);
}

void pnp_ed25519_sign(uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t seed[32])
{
    ed_sign(sig, m, n, seed);
    scrub_stack();
}

int pnp_ed25519_verify(const uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t pk[32])
{
    static const uint8_t identity[32] = {1};
    uint8_t kh[64], k[32], enc[32];
    struct pnp_sha512 s;
    pt a, p, q;
    consts();
    if (!sc_below_l(sig + 32) || pt_decode(a, pk) < 0)
        return 0;
    memcpy(q, a, sizeof q); /* small order: [8]A is the identity */
    pt_add(q, q), pt_add(q, q), pt_add(q, q);
    pt_pack(enc, q);
    if (!memcmp(enc, identity, 32))
        return 0;
    pnp_sha512_init(&s);
    pnp_sha512_update(&s, sig, 32);
    pnp_sha512_update(&s, pk, 32);
    pnp_sha512_update(&s, m, n);
    pnp_sha512_final(&s, kh);
    sc_reduce(k, kh, 64);
    fe zero;
    fe_set(zero, 0);
    fe_sub(a[0], zero, a[0]); /* -A */
    fe_sub(a[3], zero, a[3]);
    pt_mul(p, BASE, sig + 32);
    pt_mul(q, a, k);
    pt_add(p, q); /* [S]B - [k]A, which must encode as R exactly (a non-canonical R never matches) */
    pt_pack(enc, p);
    return memcmp(enc, sig, 32) == 0;
}
