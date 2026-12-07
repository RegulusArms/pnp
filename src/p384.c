/* P-384 (p384.h). Numbers are six 64-bit limbs, least significant first, kept below their modulus. Both moduli (p
 * for the field, n for scalars) use one Montgomery multiplication (R = 2^384), so there is one reduction routine to
 * check, with a final subtraction chosen by a mask. Points are homogeneous projective (X : Y : Z), the identity
 * (0 : 1 : 0), added by Renes-Costello-Batina's complete formulas for a = -3: Algorithm 4 (addition) and Algorithm 6
 * (doubling), transcribed step by step (the step numbers are the paper's). Exponents (inversions, the square root)
 * are public constants, so their loops branch only on public bits. */
#define _GNU_SOURCE
#include "p384.h"

#include "sha512.h"

#include <string.h>

typedef uint64_t u64;
__extension__ typedef unsigned __int128 u128; /* gcc and clang on 64-bit targets */

#define L 6 /* limbs */

struct mod {
    u64 m[L];  /* the modulus */
    u64 n0;    /* -m^-1 mod 2^64 */
    u64 r2[L]; /* R^2 mod m, to enter Montgomery form */
    u64 one[L]; /* R mod m: 1 in Montgomery form */
};

/* SP 800-186 3.2.1.4: p = 2^384 - 2^128 - 2^96 + 2^32 - 1, n, b, G */
static const uint8_t P_BYTES[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff};
static const uint8_t N_BYTES[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73};
static const uint8_t B_BYTES[48] = {
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
    0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
    0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef};
static const uint8_t GX_BYTES[48] = {
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7};
static const uint8_t GY_BYTES[48] = {
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f};

static struct mod MP, MN;  /* the field and the scalars */
static u64 B_M[L];         /* b in Montgomery form */
static u64 GX_M[L], GY_M[L];
static int ready;

static void from_bytes(u64 r[L], const uint8_t b[48])
{
    for (int i = 0; i < L; i++) {
        u64 v = 0;
        for (int j = 0; j < 8; j++)
            v = v << 8 | b[47 - 8 * i - 7 + j];
        r[i] = v;
    }
}

static void to_bytes(uint8_t b[48], const u64 a[L])
{
    for (int i = 0; i < L; i++)
        for (int j = 0; j < 8; j++)
            b[47 - 8 * i - j] = (uint8_t)(a[i] >> (8 * j));
}

/* r = a - b; returns the borrow (0 or 1) */
static u64 sub_raw(u64 r[L], const u64 a[L], const u64 b[L])
{
    u64 borrow = 0;
    for (int i = 0; i < L; i++) {
        u128 d = (u128)a[i] - b[i] - borrow;
        r[i] = (u64)d;
        borrow = (u64)(d >> 64) & 1;
    }
    return borrow;
}

/* r = a + b; returns the carry */
static u64 add_raw(u64 r[L], const u64 a[L], const u64 b[L])
{
    u64 carry = 0;
    for (int i = 0; i < L; i++) {
        u128 s = (u128)a[i] + b[i] + carry;
        r[i] = (u64)s;
        carry = (u64)(s >> 64);
    }
    return carry;
}

/* r = mask ? a : b, mask all ones or zero */
static void sel(u64 r[L], u64 mask, const u64 a[L], const u64 b[L])
{
    for (int i = 0; i < L; i++)
        r[i] = (a[i] & mask) | (b[i] & ~mask);
}

static void mod_add(u64 r[L], const u64 a[L], const u64 b[L], const struct mod *m)
{
    u64 s[L], t[L];
    u64 carry = add_raw(s, a, b);
    u64 borrow = sub_raw(t, s, m->m);
    /* a + b < m exactly when the subtraction borrowed and the addition didn't carry: keep s then */
    sel(r, -(borrow & (carry ^ 1)), s, t);
}

static void mod_sub(u64 r[L], const u64 a[L], const u64 b[L], const struct mod *m)
{
    u64 d[L], t[L];
    u64 borrow = sub_raw(d, a, b);
    add_raw(t, d, m->m);
    sel(r, -borrow, t, d);
}

/* Montgomery multiplication: r = a b R^-1 mod m (CIOS: interleave one row of the product with one reduction step) */
static void mont_mul(u64 r[L], const u64 a[L], const u64 b[L], const struct mod *m)
{
    u64 t[L + 2] = {0};
    for (int i = 0; i < L; i++) {
        u128 c = 0;
        for (int j = 0; j < L; j++) {
            c += (u128)a[j] * b[i] + t[j];
            t[j] = (u64)c;
            c >>= 64;
        }
        c += t[L];
        t[L] = (u64)c;
        t[L + 1] = (u64)(c >> 64);
        u64 q = t[0] * m->n0; /* makes t + q m divisible by 2^64 */
        c = (u128)q * m->m[0] + t[0];
        c >>= 64;
        for (int j = 1; j < L; j++) {
            c += (u128)q * m->m[j] + t[j];
            t[j - 1] = (u64)c;
            c >>= 64;
        }
        c += t[L];
        t[L - 1] = (u64)c;
        t[L] = t[L + 1] + (u64)(c >> 64);
    }
    /* t < 2m: subtract m unless that goes negative (t[L] counts the bit above the six limbs) */
    u64 s[L];
    u64 borrow = sub_raw(s, t, m->m);
    u64 neg = (u64)(t[L] < borrow); /* t[L] is 0 or 1 */
    sel(r, -neg, t, s);
    explicit_bzero(t, sizeof t);
}

static void to_mont(u64 r[L], const u64 a[L], const struct mod *m) { mont_mul(r, a, m->r2, m); }

static void from_mont(u64 r[L], const u64 a[L], const struct mod *m)
{
    static const u64 one[L] = {1};
    mont_mul(r, a, one, m);
}

/* r = a^e for a public exponent e (big-endian bytes); a and r in Montgomery form */
static void mont_pow(u64 r[L], const u64 a[L], const uint8_t e[48], const struct mod *m)
{
    u64 x[L];
    memcpy(x, m->one, sizeof x);
    for (int i = 0; i < 384; i++) {
        mont_mul(x, x, x, m);
        if (e[i / 8] >> (7 - i % 8) & 1) /* public exponent bits */
            mont_mul(x, x, a, m);
    }
    memcpy(r, x, sizeof x);
    explicit_bzero(x, sizeof x);
}

/* a^-1 = a^(m-2) (Fermat; m prime), in Montgomery form */
static void mont_inv(u64 r[L], const u64 a[L], const struct mod *m, const uint8_t mbytes[48])
{
    uint8_t e[48];
    memcpy(e, mbytes, 48);
    e[47] -= 2; /* both moduli end in a byte >= 2 */
    mont_pow(r, a, e, m);
}

static u64 is_zero(const u64 a[L])
{
    u64 acc = 0;
    for (int i = 0; i < L; i++)
        acc |= a[i];
    return ((acc | -acc) >> 63) ^ 1; /* 1 if a = 0 */
}

/* 1 if a < m (constant time) */
static u64 below(const u64 a[L], const u64 m[L])
{
    u64 t[L];
    return sub_raw(t, a, m);
}

static void setup_mod(struct mod *M, const uint8_t mb[48])
{
    from_bytes(M->m, mb);
    u64 inv = 1; /* Newton's iteration for m^-1 mod 2^64: each step doubles the correct low bits */
    for (int i = 0; i < 6; i++)
        inv *= 2 - M->m[0] * inv;
    M->n0 = -inv;
    /* R mod m and R^2 mod m by doubling 1, 768 times, mod m (public values) */
    u64 x[L] = {1};
    for (int i = 0; i < 768; i++) {
        mod_add(x, x, x, M);
        if (i == 383)
            memcpy(M->one, x, sizeof x);
    }
    memcpy(M->r2, x, sizeof x);
}

static void init(void)
{
    if (ready)
        return;
    setup_mod(&MP, P_BYTES);
    setup_mod(&MN, N_BYTES);
    u64 t[L];
    from_bytes(t, B_BYTES);
    to_mont(B_M, t, &MP);
    from_bytes(t, GX_BYTES);
    to_mont(GX_M, t, &MP);
    from_bytes(t, GY_BYTES);
    to_mont(GY_M, t, &MP);
    ready = 1;
}

/* ---- points ---- */

struct pt {
    u64 x[L], y[L], z[L]; /* Montgomery form */
};

#define FM(r, a, b) mont_mul(r, a, b, &MP)
#define FA(r, a, b) mod_add(r, a, b, &MP)
#define FS(r, a, b) mod_sub(r, a, b, &MP)

/* Renes-Costello-Batina, Algorithm 4: complete addition, a = -3. r may alias p or q. */
static void pt_add(struct pt *r, const struct pt *p, const struct pt *q)
{
    u64 t0[L], t1[L], t2[L], t3[L], t4[L], X3[L], Y3[L], Z3[L];
    const u64 *X1 = p->x, *Y1 = p->y, *Z1 = p->z, *X2 = q->x, *Y2 = q->y, *Z2 = q->z;
    FM(t0, X1, X2);  /* 1 */
    FM(t1, Y1, Y2);  /* 2 */
    FM(t2, Z1, Z2);  /* 3 */
    FA(t3, X1, Y1);  /* 4 */
    FA(t4, X2, Y2);  /* 5 */
    FM(t3, t3, t4);  /* 6 */
    FA(t4, t0, t1);  /* 7 */
    FS(t3, t3, t4);  /* 8 */
    FA(t4, Y1, Z1);  /* 9 */
    FA(X3, Y2, Z2);  /* 10 */
    FM(t4, t4, X3);  /* 11 */
    FA(X3, t1, t2);  /* 12 */
    FS(t4, t4, X3);  /* 13 */
    FA(X3, X1, Z1);  /* 14 */
    FA(Y3, X2, Z2);  /* 15 */
    FM(X3, X3, Y3);  /* 16 */
    FA(Y3, t0, t2);  /* 17 */
    FS(Y3, X3, Y3);  /* 18 */
    FM(Z3, B_M, t2); /* 19 */
    FS(X3, Y3, Z3);  /* 20 */
    FA(Z3, X3, X3);  /* 21 */
    FA(X3, X3, Z3);  /* 22 */
    FS(Z3, t1, X3);  /* 23 */
    FA(X3, t1, X3);  /* 24 */
    FM(Y3, B_M, Y3); /* 25 */
    FA(t1, t2, t2);  /* 26 */
    FA(t2, t1, t2);  /* 27 */
    FS(Y3, Y3, t2);  /* 28 */
    FS(Y3, Y3, t0);  /* 29 */
    FA(t1, Y3, Y3);  /* 30 */
    FA(Y3, t1, Y3);  /* 31 */
    FA(t1, t0, t0);  /* 32 */
    FA(t0, t1, t0);  /* 33 */
    FS(t0, t0, t2);  /* 34 */
    FM(t1, t4, Y3);  /* 35 */
    FM(t2, t0, Y3);  /* 36 */
    FM(Y3, X3, Z3);  /* 37 */
    FA(Y3, Y3, t2);  /* 38 */
    FM(X3, t3, X3);  /* 39 */
    FS(X3, X3, t1);  /* 40 */
    FM(Z3, t4, Z3);  /* 41 */
    FM(t1, t3, t0);  /* 42 */
    FA(Z3, Z3, t1);  /* 43 */
    memcpy(r->x, X3, sizeof X3);
    memcpy(r->y, Y3, sizeof Y3);
    memcpy(r->z, Z3, sizeof Z3);
}

/* Renes-Costello-Batina, Algorithm 6: doubling, a = -3. r may alias p. */
static void pt_dbl(struct pt *r, const struct pt *p)
{
    u64 t0[L], t1[L], t2[L], t3[L], X3[L], Y3[L], Z3[L];
    const u64 *X = p->x, *Y = p->y, *Z = p->z;
    FM(t0, X, X);    /* 1 */
    FM(t1, Y, Y);    /* 2 */
    FM(t2, Z, Z);    /* 3 */
    FM(t3, X, Y);    /* 4 */
    FA(t3, t3, t3);  /* 5 */
    FM(Z3, X, Z);    /* 6 */
    FA(Z3, Z3, Z3);  /* 7 */
    FM(Y3, B_M, t2); /* 8 */
    FS(Y3, Y3, Z3);  /* 9 */
    FA(X3, Y3, Y3);  /* 10 */
    FA(Y3, X3, Y3);  /* 11 */
    FS(X3, t1, Y3);  /* 12 */
    FA(Y3, t1, Y3);  /* 13 */
    FM(Y3, X3, Y3);  /* 14 */
    FM(X3, X3, t3);  /* 15 */
    FA(t3, t2, t2);  /* 16 */
    FA(t2, t2, t3);  /* 17 */
    FM(Z3, B_M, Z3); /* 18 */
    FS(Z3, Z3, t2);  /* 19 */
    FS(Z3, Z3, t0);  /* 20 */
    FA(t3, Z3, Z3);  /* 21 */
    FA(Z3, Z3, t3);  /* 22 */
    FA(t3, t0, t0);  /* 23 */
    FA(t0, t3, t0);  /* 24 */
    FS(t0, t0, t2);  /* 25 */
    FM(t0, t0, Z3);  /* 26 */
    FA(Y3, Y3, t0);  /* 27 */
    FM(t0, Y, Z);    /* 28 */
    FA(t0, t0, t0);  /* 29 */
    FM(Z3, t0, Z3);  /* 30 */
    FS(X3, X3, Z3);  /* 31 */
    FM(Z3, t0, t1);  /* 32 */
    FA(Z3, Z3, Z3);  /* 33 */
    FA(Z3, Z3, Z3);  /* 34 */
    memcpy(r->x, X3, sizeof X3);
    memcpy(r->y, Y3, sizeof Y3);
    memcpy(r->z, Z3, sizeof Z3);
}

static void pt_identity(struct pt *r)
{
    memset(r, 0, sizeof *r);
    memcpy(r->y, MP.one, sizeof r->y);
}

/* r = k P, k a 48-byte big-endian scalar: 4-bit fixed windows, the table entry picked by a masked scan of all 16 */
static void pt_mul(struct pt *r, const uint8_t k[48], const struct pt *p)
{
    struct pt tab[16], acc, e;
    pt_identity(&tab[0]);
    tab[1] = *p;
    for (int i = 2; i < 16; i++)
        pt_add(&tab[i], &tab[i - 1], p);
    pt_identity(&acc);
    for (int i = 0; i < 96; i++) {
        unsigned w = (unsigned)(k[i / 2] >> (i % 2 ? 0 : 4)) & 15;
        for (int d = 0; d < 4; d++)
            pt_dbl(&acc, &acc);
        memset(&e, 0, sizeof e);
        for (unsigned j = 0; j < 16; j++) {
            u64 diff = (u64)(j ^ w);
            u64 mask = ((diff | -diff) >> 63) - 1; /* all ones when j == w */
            for (int l = 0; l < L; l++) {
                e.x[l] |= tab[j].x[l] & mask;
                e.y[l] |= tab[j].y[l] & mask;
                e.z[l] |= tab[j].z[l] & mask;
            }
        }
        pt_add(&acc, &acc, &e);
    }
    *r = acc;
    explicit_bzero(tab, sizeof tab);
    explicit_bzero(&acc, sizeof acc);
    explicit_bzero(&e, sizeof e);
}

/* affine x and y (plain form); -1 for the point at infinity */
static int pt_affine(u64 x[L], u64 y[L], const struct pt *p)
{
    u64 zi[L], t[L];
    from_mont(t, p->z, &MP);
    if (is_zero(t)) /* only for the identity: a guard against a bug, not secret-dependent in valid use */
        return -1;
    mont_inv(zi, p->z, &MP, P_BYTES);
    FM(t, p->x, zi);
    from_mont(x, t, &MP);
    FM(t, p->y, zi);
    from_mont(y, t, &MP);
    explicit_bzero(zi, sizeof zi);
    explicit_bzero(t, sizeof t);
    return 0;
}

static void base(struct pt *g)
{
    memcpy(g->x, GX_M, sizeof g->x);
    memcpy(g->y, GY_M, sizeof g->y);
    memcpy(g->z, MP.one, sizeof g->z);
}

/* SEC 1 2.3.4 decompression with pnp's checks (p384.h); the point in Montgomery form with Z = 1 */
static int decode(struct pt *r, const uint8_t pk[PNP_P384_PK])
{
    static const uint8_t SQRT_EXP[48] = { /* (p + 1) / 4: p = 3 mod 4, so a square a has root a^((p+1)/4) */
        0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbf, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00};
    u64 x[L], xm[L], rhs[L], t[L], y[L], y2[L];
    if (pk[0] != 2 && pk[0] != 3)
        return -1;
    from_bytes(x, pk + 1);
    if (!below(x, MP.m)) /* x >= p: the non-canonical twin of some x - p */
        return -1;
    to_mont(xm, x, &MP);
    FM(t, xm, xm);
    FM(rhs, t, xm);   /* x^3 */
    FA(t, xm, xm);
    FA(t, t, xm);     /* 3x */
    FS(rhs, rhs, t);  /* x^3 - 3x */
    FA(rhs, rhs, B_M); /* + b */
    mont_pow(y, rhs, SQRT_EXP, &MP);
    FM(y2, y, y);
    from_mont(t, y2, &MP);
    from_mont(x, rhs, &MP);
    u64 d[L];
    sub_raw(d, t, x);
    if (!is_zero(d)) /* rhs isn't a square: no point has this x */
        return -1;
    from_mont(t, y, &MP);
    if ((t[0] & 1) != (u64)(pk[0] & 1)) { /* the other root: p - y */
        u64 zero[L] = {0};
        FS(y, zero, y);
    }
    memcpy(r->x, xm, sizeof xm);
    memcpy(r->y, y, sizeof y);
    memcpy(r->z, MP.one, sizeof r->z);
    return 0;
}

static void encode(uint8_t pk[PNP_P384_PK], const u64 x[L], const u64 y[L])
{
    pk[0] = (uint8_t)(2 | (y[0] & 1));
    to_bytes(pk + 1, x);
}

/* What the wipes in these functions can't reach: values the compiler keeps in registers and spills to the stack (a
 * carry, a product's halves, SHA-384's working variables). Each public function that touches the private scalar
 * does its work in a function of its own (noinline), about 6 KiB deep at most, then calls this, which zeroes 16 KiB
 * from just below it (tests/test_pq.c compares the stack after signatures with two keys). */
static __attribute__((noinline)) void scrub_stack(void)
{
    uint8_t z[16384];
    explicit_bzero(z, sizeof z);
    __asm__ __volatile__("" : : "r"(z) : "memory"); /* z is used: the wipe is kept */
}

int pnp_p384_sk_ok(const uint8_t sk[PNP_P384_SK])
{
    init();
    u64 k[L];
    from_bytes(k, sk);
    int ok = (int)(below(k, MN.m) & (is_zero(k) ^ 1));
    explicit_bzero(k, sizeof k);
    return ok;
}

int pnp_p384_pk_ok(const uint8_t pk[PNP_P384_PK])
{
    init();
    struct pt q;
    return decode(&q, pk) == 0;
}

static __attribute__((noinline)) int p_pub(uint8_t pk[PNP_P384_PK], const uint8_t sk[PNP_P384_SK])
{
    if (!pnp_p384_sk_ok(sk))
        return -1;
    struct pt g, q;
    u64 x[L], y[L];
    base(&g);
    pt_mul(&q, sk, &g);
    if (pt_affine(x, y, &q) < 0)
        return -1;
    encode(pk, x, y);
    explicit_bzero(&q, sizeof q);
    return 0;
}

int pnp_p384_pub(uint8_t pk[PNP_P384_PK], const uint8_t sk[PNP_P384_SK])
{
    int r = p_pub(pk, sk);
    scrub_stack();
    return r;
}

static __attribute__((noinline)) int p_ecdh(uint8_t ss[PNP_P384_SS], const uint8_t sk[PNP_P384_SK],
                                            const uint8_t pk[PNP_P384_PK])
{
    struct pt q, s;
    u64 x[L], y[L];
    if (!pnp_p384_sk_ok(sk) || decode(&q, pk) < 0)
        return -1;
    pt_mul(&s, sk, &q);
    int r = pt_affine(x, y, &s); /* SP 800-56A: the point at infinity is an error (impossible for valid inputs) */
    if (r == 0)
        to_bytes(ss, x);
    explicit_bzero(&s, sizeof s);
    explicit_bzero(x, sizeof x);
    explicit_bzero(y, sizeof y);
    return r;
}

int pnp_p384_ecdh(uint8_t ss[PNP_P384_SS], const uint8_t sk[PNP_P384_SK], const uint8_t pk[PNP_P384_PK])
{
    int r = p_ecdh(ss, sk, pk);
    scrub_stack();
    return r;
}

/* a mod n for a 384-bit a: n > 2^383, so at most one subtraction */
static void reduce_n(u64 r[L], const u64 a[L])
{
    u64 t[L];
    u64 borrow = sub_raw(t, a, MN.m);
    sel(r, -borrow, a, t);
}

/* RFC 6979 3.2 with SHA-384 (hlen = qlen = 384): k from the key x and the message hash, and with the 48 hedge
 * bytes appended to the seed material in steps d and f (section 3.6's additional data; in HMAC_DRBG terms, section
 * 3.3, more seed). Returns candidates in turn: call again (cont = 1) to step past a rejected k. */
struct rfc6979 {
    uint8_t K[48], V[48];
};

static void hmac2(uint8_t out[48], const uint8_t key[48], const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                  const uint8_t *c, size_t cl, const uint8_t *d, size_t dl, const uint8_t *e, size_t el)
{
    struct pnp_hmac384 h;
    pnp_hmac384_init(&h, key, 48);
    pnp_hmac384_update(&h, a, al);
    pnp_hmac384_update(&h, b, bl);
    pnp_hmac384_update(&h, c, cl);
    pnp_hmac384_update(&h, d, dl);
    pnp_hmac384_update(&h, e, el);
    pnp_hmac384_final(&h, out);
}

static void k_start(struct rfc6979 *g, const uint8_t x[48], const uint8_t h1[48], const uint8_t *hedge)
{
    static const uint8_t z = 0, o = 1;
    size_t hl = hedge ? PNP_P384_HEDGE : 0;
    memset(g->V, 1, 48);                                          /* b */
    memset(g->K, 0, 48);                                          /* c */
    hmac2(g->K, g->K, g->V, 48, &z, 1, x, 48, h1, 48, hedge, hl); /* d */
    hmac2(g->V, g->K, g->V, 48, NULL, 0, NULL, 0, NULL, 0, NULL, 0); /* e */
    hmac2(g->K, g->K, g->V, 48, &o, 1, x, 48, h1, 48, hedge, hl); /* f */
    hmac2(g->V, g->K, g->V, 48, NULL, 0, NULL, 0, NULL, 0, NULL, 0); /* g */
}

static void k_next(struct rfc6979 *g, uint8_t k[48], int cont)
{
    static const uint8_t z = 0;
    if (cont) { /* h.3: K = HMAC_K(V || 0x00), V = HMAC_K(V) */
        hmac2(g->K, g->K, g->V, 48, &z, 1, NULL, 0, NULL, 0, NULL, 0);
        hmac2(g->V, g->K, g->V, 48, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
    }
    hmac2(g->V, g->K, g->V, 48, NULL, 0, NULL, 0, NULL, 0, NULL, 0); /* h.2: one block is qlen bits */
    memcpy(k, g->V, 48);
}

static __attribute__((noinline)) int p_sign(uint8_t sig[PNP_P384_SIG], const uint8_t sk[PNP_P384_SK], const void *m,
                                            size_t mlen, const uint8_t *hedge)
{
    if (!pnp_p384_sk_ok(sk))
        return -1;
    uint8_t h[48], h1[48], kb[48];
    u64 e[L], d[L], k[L], r[L], s[L], t[L], x[L], y[L];
    struct rfc6979 g;
    struct pt gp, R;
    pnp_sha384(h, m, mlen);
    from_bytes(t, h);
    reduce_n(e, t); /* bits2int(h) = h (qlen = hlen); mod n for both e and bits2octets */
    to_bytes(h1, e);
    k_start(&g, sk, h1, hedge);
    base(&gp);
    for (int tries = 0;; tries++) {
        k_next(&g, kb, tries > 0);
        if (!pnp_p384_sk_ok(kb)) /* k must be in [1, n-1]; fails with probability about 2^-190 */
            continue;
        pt_mul(&R, kb, &gp);
        if (pt_affine(x, y, &R) < 0)
            continue;
        reduce_n(r, x); /* r = x mod n (p < 2n) */
        if (is_zero(r))
            continue;
        /* s = k^-1 (e + r d) mod n, all in Montgomery form mod n */
        u64 km[L], ki[L], rm[L], dm[L], em[L];
        from_bytes(k, kb);
        to_mont(km, k, &MN);
        mont_inv(ki, km, &MN, N_BYTES);
        from_bytes(d, sk);
        to_mont(dm, d, &MN);
        to_mont(rm, r, &MN);
        to_mont(em, e, &MN);
        mont_mul(t, rm, dm, &MN);
        mod_add(t, t, em, &MN);
        mont_mul(t, t, ki, &MN);
        from_mont(s, t, &MN);
        explicit_bzero(km, sizeof km);
        explicit_bzero(ki, sizeof ki);
        explicit_bzero(dm, sizeof dm);
        if (is_zero(s))
            continue;
        break;
    }
    /* low s: if s > n/2, write n - s (the same signature's other encoding) */
    u64 ns[L], half[L];
    sub_raw(ns, MN.m, s);
    for (int i = 0; i < L; i++) /* half = (n - 1) / 2 = n >> 1 (n odd) */
        half[i] = MN.m[i] >> 1 | (i + 1 < L ? MN.m[i + 1] << 63 : 0);
    u64 high = below(half, s); /* half < s */
    sel(s, -high, ns, s);
    to_bytes(sig, r);
    to_bytes(sig + 48, s);
    explicit_bzero(&g, sizeof g);
    explicit_bzero(kb, sizeof kb);
    explicit_bzero(k, sizeof k);
    explicit_bzero(d, sizeof d);
    explicit_bzero(t, sizeof t);
    explicit_bzero(&R, sizeof R);
    return 0;
}

int pnp_p384_sign(uint8_t sig[PNP_P384_SIG], const uint8_t sk[PNP_P384_SK], const void *m, size_t mlen,
                  const uint8_t *hedge)
{
    int r = p_sign(sig, sk, m, mlen, hedge);
    scrub_stack();
    return r;
}

int pnp_p384_verify(const uint8_t sig[PNP_P384_SIG], const uint8_t pk[PNP_P384_PK], const void *m, size_t mlen)
{
    init();
    uint8_t h[48], u1b[48], u2b[48];
    u64 r[L], s[L], e[L], t[L], half[L], x[L], y[L];
    struct pt q, g, a, b;
    if (decode(&q, pk) < 0)
        return -1;
    from_bytes(r, sig);
    from_bytes(s, sig + 48);
    if (is_zero(r) || is_zero(s) || !below(r, MN.m) || !below(s, MN.m))
        return -1;
    for (int i = 0; i < L; i++)
        half[i] = MN.m[i] >> 1 | (i + 1 < L ? MN.m[i + 1] << 63 : 0);
    if (below(half, s)) /* high s: pnp's own rule, one encoding per signature */
        return -1;
    pnp_sha384(h, m, mlen);
    from_bytes(t, h);
    reduce_n(e, t);
    /* u1 = e s^-1, u2 = r s^-1 mod n; R = u1 G + u2 Q; valid if R isn't the identity and x(R) mod n = r */
    u64 sm[L], si[L], u[L];
    to_mont(sm, s, &MN);
    mont_inv(si, sm, &MN, N_BYTES);
    to_mont(t, e, &MN);
    mont_mul(u, t, si, &MN);
    from_mont(t, u, &MN);
    to_bytes(u1b, t);
    to_mont(t, r, &MN);
    mont_mul(u, t, si, &MN);
    from_mont(t, u, &MN);
    to_bytes(u2b, t);
    base(&g);
    pt_mul(&a, u1b, &g);
    pt_mul(&b, u2b, &q);
    pt_add(&a, &a, &b);
    if (pt_affine(x, y, &a) < 0)
        return -1;
    reduce_n(t, x);
    sub_raw(u, t, r);
    return is_zero(u) ? 0 : -1;
}
