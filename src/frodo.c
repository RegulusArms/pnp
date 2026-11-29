/* FrodoKEM-1344-SHAKE, written for reading, not speed. Parameters: n = 1344, nbar = 8, q = 2^16 (all arithmetic is
 * on uint16_t, so mod q is free), B = 4 bits per matrix entry of the message, error distribution from a 6-step
 * CDF table, matrix A from SHAKE128, every other hash SHAKE256. Lengths: seedA 16, s 32, seedSE 64, salt 64,
 * mu 32, H(pk) 32, shared secret 32.
 *
 * The scheme, as the FrodoKEM specification gives it (and as liboqs, the test-vector source, implements it):
 *   KeyGen:  seedA = SHAKE256(z, 16); (S^T, E) from SHAKE256(0x5F || seedSE); B = A S + E;
 *            pk = seedA || pack(B); sk = s || pk || S^T || H(pk)
 *   Encaps:  (seedSE, k) = SHAKE256(H(pk) || mu || salt); (S', E', E'') from SHAKE256(0x96 || seedSE);
 *            B' = S' A + E'; V = S' B + E''; C = V + encode(mu); ct = pack(B') || pack(C) || salt;
 *            ss = SHAKE256(ct || k)
 *   Decaps:  mu' = decode(C - B' S); re-encrypt with mu' to get B'', C''; ss = SHAKE256(ct || k') if they match
 *            the ciphertext, else SHAKE256(ct || s): the choice is made with masks, never a branch.
 * Row i of A is SHAKE128(LE16(i) || seedA), read as 1344 little-endian 16-bit numbers. */
#define _GNU_SOURCE
#include "frodo.h"

#include "keccak.h"

#include <string.h>

#define NN 1344
#define NBAR 8
#define BBITS 4
#define SEED_A 16
#define LEN_S 32
#define SEED_SE 64
#define SALT 64
#define MU 32
#define PKH 32
#define SS 32
#define B_BYTES (2 * NN * NBAR) /* pack(B) with 16 bits each */
#define C2_BYTES (2 * NBAR * NBAR)
/* Products are taken as uint32_t: two uint16_t would be promoted to (signed) int, and 65535 * 65535 overflows it.
 * Only the low 16 bits are kept (mod q = 2^16). */

/* The error distribution's table (FrodoKEM-1344, chi): a sample is the number of entries below a 15-bit
 * random value, its sign from one more bit. The table's 7th entry (32767) is never reached, so it's left out. */
static const uint16_t cdf[6] = {9142, 23462, 30338, 32361, 32725, 32765};

static uint16_t sample(uint16_t r)
{
    uint16_t prnd = r >> 1, sign = r & 1, v = 0;
    for (int j = 0; j < 6; j++)
        v += (uint16_t)(cdf[j] - prnd) >> 15; /* 1 when cdf[j] < prnd, without a branch */
    return (uint16_t)(((uint16_t)-sign ^ v) + sign); /* v or -v (mod 2^16) */
}

/* count 16-bit numbers from SHAKE256(domain || seedSE), little-endian, each turned into an error sample */
static void sample_matrix(uint16_t *out, size_t count, uint8_t domain, const uint8_t seed_se[SEED_SE])
{
    struct pnp_keccak s;
    uint8_t two[2];
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, &domain, 1);
    pnp_keccak_absorb(&s, seed_se, SEED_SE);
    for (size_t i = 0; i < count; i++) {
        pnp_keccak_squeeze(&s, two, 2);
        out[i] = sample((uint16_t)(two[0] | two[1] << 8));
    }
    explicit_bzero(two, sizeof two);
    pnp_keccak_wipe(&s);
}

/* row i of A */
static void a_row(uint16_t row[NN], uint16_t i, const uint8_t seed_a[SEED_A])
{
    uint8_t in[2 + SEED_A], bytes[2 * NN];
    in[0] = (uint8_t)i;
    in[1] = (uint8_t)(i >> 8);
    memcpy(in + 2, seed_a, SEED_A);
    pnp_shake128(bytes, sizeof bytes, in, sizeof in);
    for (int j = 0; j < NN; j++)
        row[j] = (uint16_t)(bytes[2 * j] | bytes[2 * j + 1] << 8);
}

/* out (n x nbar) = A S + E, with S given transposed (st: nbar x n) and E n x nbar */
static void mul_as_plus_e(uint16_t *out, const uint16_t *st, const uint16_t *e, const uint8_t seed_a[SEED_A])
{
    uint16_t row[NN];
    for (int i = 0; i < NN; i++) {
        a_row(row, (uint16_t)i, seed_a);
        for (int k = 0; k < NBAR; k++) {
            uint16_t sum = e[i * NBAR + k];
            for (int j = 0; j < NN; j++)
                sum = (uint16_t)(sum + (uint32_t)row[j] * st[k * NN + j]);
            out[i * NBAR + k] = sum;
        }
    }
}

/* out (nbar x n) = S' A + E' (S' and E' nbar x n): row j of A adds S'[.][j] times itself to every output row */
static void mul_sa_plus_e(uint16_t *out, const uint16_t *sp, const uint16_t *ep, const uint8_t seed_a[SEED_A])
{
    uint16_t row[NN];
    memcpy(out, ep, sizeof(uint16_t) * NN * NBAR);
    for (int j = 0; j < NN; j++) {
        a_row(row, (uint16_t)j, seed_a);
        for (int i = 0; i < NBAR; i++) {
            uint16_t s = sp[i * NN + j];
            for (int k = 0; k < NN; k++)
                out[i * NN + k] = (uint16_t)(out[i * NN + k] + (uint32_t)s * row[k]);
        }
    }
}

/* out (nbar x nbar) = S' B + E'' (B: n x nbar) */
static void mul_sb_plus_e(uint16_t *out, const uint16_t *b, const uint16_t *sp, const uint16_t *epp)
{
    for (int k = 0; k < NBAR; k++)
        for (int i = 0; i < NBAR; i++) {
            uint16_t sum = epp[k * NBAR + i];
            for (int j = 0; j < NN; j++)
                sum = (uint16_t)(sum + (uint32_t)sp[k * NN + j] * b[j * NBAR + i]);
            out[k * NBAR + i] = sum;
        }
}

/* out (nbar x nbar) = B' S (B': nbar x n, S given transposed) */
static void mul_bs(uint16_t *out, const uint16_t *bp, const uint16_t *st)
{
    for (int i = 0; i < NBAR; i++)
        for (int j = 0; j < NBAR; j++) {
            uint16_t sum = 0;
            for (int k = 0; k < NN; k++)
                sum = (uint16_t)(sum + (uint32_t)bp[i * NN + k] * st[j * NN + k]);
            out[i * NBAR + j] = sum;
        }
}

/* pack/unpack with 16 bits per number: big-endian (the specification's bit order, MSB first) */
static void pack16(uint8_t *out, const uint16_t *in, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        out[2 * i] = (uint8_t)(in[i] >> 8);
        out[2 * i + 1] = (uint8_t)in[i];
    }
}

static void unpack16(uint16_t *out, const uint8_t *in, size_t count)
{
    for (size_t i = 0; i < count; i++)
        out[i] = (uint16_t)(in[2 * i] << 8 | in[2 * i + 1]);
}

/* encode: mu's 256 bits, 4 at a time (low nibble of each byte first), into the top 4 bits of 64 numbers mod q */
static void encode(uint16_t out[NBAR * NBAR], const uint8_t mu[MU])
{
    for (int p = 0; p < NBAR * NBAR; p++)
        out[p] = (uint16_t)(((mu[p / 2] >> (4 * (p & 1))) & 0xf) << (16 - BBITS));
}

/* decode: round each number to its nearest multiple of q/16 */
static void decode(uint8_t mu[MU], const uint16_t in[NBAR * NBAR])
{
    memset(mu, 0, MU);
    for (int p = 0; p < NBAR * NBAR; p++) {
        unsigned v = ((unsigned)in[p] + (1u << (16 - BBITS - 1))) >> (16 - BBITS);
        mu[p / 2] |= (uint8_t)((v & 0xf) << (4 * (p & 1)));
    }
}

void pnp_frodo_keygen(uint8_t pk[PNP_FRODO_PK], uint8_t sk[PNP_FRODO_SK], const uint8_t rnd[PNP_FRODO_KEYGEN_RND])
{
    _Static_assert(PNP_FRODO_PK == SEED_A + B_BYTES, "public key size");
    _Static_assert(PNP_FRODO_SK == LEN_S + PNP_FRODO_PK + 2 * NN * NBAR + PKH, "private key size");
    const uint8_t *s = rnd, *seed_se = rnd + LEN_S, *z = rnd + LEN_S + SEED_SE;
    uint16_t st_e[2 * NN * NBAR] = {0}, b[NN * NBAR]; /* S^T then E; zeroed for the analyzer */
    uint16_t *st = st_e, *e = st_e + NN * NBAR;

    pnp_shake256(pk, SEED_A, z, SEED_A);
    sample_matrix(st_e, 2 * NN * NBAR, 0x5f, seed_se);
    mul_as_plus_e(b, st, e, pk);
    pack16(pk + SEED_A, b, NN * NBAR);

    memcpy(sk, s, LEN_S);
    memcpy(sk + LEN_S, pk, PNP_FRODO_PK);
    uint8_t *sk_st = sk + LEN_S + PNP_FRODO_PK;
    for (int i = 0; i < NN * NBAR; i++) { /* S^T stored little-endian */
        sk_st[2 * i] = (uint8_t)st[i];
        sk_st[2 * i + 1] = (uint8_t)(st[i] >> 8);
    }
    pnp_shake256(sk_st + 2 * NN * NBAR, PKH, pk, PNP_FRODO_PK);
    explicit_bzero(st_e, sizeof st_e);
}

/* The shared part of Encaps and Decaps: from H(pk), mu and salt, the ciphertext's c1 and c2 numbers and k */
static void encrypt(uint16_t bp[NN * NBAR], uint16_t c[NBAR * NBAR], uint8_t k[SS], const uint8_t pk[PNP_FRODO_PK],
                    const uint8_t pkh[PKH], const uint8_t mu[MU], const uint8_t salt[SALT])
{
    uint8_t g2in[PKH + MU + SALT], g2out[SEED_SE + SS];
    /* zeroed first only so the analyzer can see sample_matrix fills them before use */
    uint16_t sp_all[(2 * NN + NBAR) * NBAR] = {0}, b[NN * NBAR], v[NBAR * NBAR], m[NBAR * NBAR];
    uint16_t *sp = sp_all, *ep = sp_all + NN * NBAR, *epp = sp_all + 2 * NN * NBAR;

    memcpy(g2in, pkh, PKH);
    memcpy(g2in + PKH, mu, MU);
    memcpy(g2in + PKH + MU, salt, SALT);
    pnp_shake256(g2out, sizeof g2out, g2in, sizeof g2in);
    memcpy(k, g2out + SEED_SE, SS);

    sample_matrix(sp_all, (2 * NN + NBAR) * NBAR, 0x96, g2out);
    mul_sa_plus_e(bp, sp, ep, pk);
    unpack16(b, pk + SEED_A, NN * NBAR);
    mul_sb_plus_e(v, b, sp, epp);
    encode(m, mu);
    for (int i = 0; i < NBAR * NBAR; i++)
        c[i] = (uint16_t)(v[i] + m[i]);

    explicit_bzero(g2in, sizeof g2in);
    explicit_bzero(g2out, sizeof g2out);
    explicit_bzero(sp_all, sizeof sp_all);
    explicit_bzero(v, sizeof v);
    explicit_bzero(m, sizeof m);
}

/* ss = SHAKE256(ct || key) */
static void final_ss(uint8_t ss[SS], const uint8_t ct[PNP_FRODO_CT], const uint8_t key[SS])
{
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, ct, PNP_FRODO_CT);
    pnp_keccak_absorb(&s, key, SS);
    pnp_keccak_squeeze(&s, ss, SS);
    pnp_keccak_wipe(&s);
}

void pnp_frodo_encaps(uint8_t ct[PNP_FRODO_CT], uint8_t ss[PNP_FRODO_SS], const uint8_t pk[PNP_FRODO_PK],
                      const uint8_t rnd[PNP_FRODO_ENCAPS_RND])
{
    _Static_assert(PNP_FRODO_CT == B_BYTES + C2_BYTES + SALT, "ciphertext size");
    const uint8_t *mu = rnd, *salt = rnd + MU;
    uint8_t pkh[PKH], k[SS];
    uint16_t bp[NN * NBAR], c[NBAR * NBAR];
    pnp_shake256(pkh, PKH, pk, PNP_FRODO_PK);
    encrypt(bp, c, k, pk, pkh, mu, salt);
    pack16(ct, bp, NN * NBAR);
    pack16(ct + B_BYTES, c, NBAR * NBAR);
    memcpy(ct + B_BYTES + C2_BYTES, salt, SALT);
    final_ss(ss, ct, k);
    explicit_bzero(k, sizeof k);
}

void pnp_frodo_decaps(uint8_t ss[PNP_FRODO_SS], const uint8_t ct[PNP_FRODO_CT], const uint8_t sk[PNP_FRODO_SK])
{
    const uint8_t *s = sk, *pk = sk + LEN_S, *sk_st = sk + LEN_S + PNP_FRODO_PK;
    const uint8_t *pkh = sk_st + 2 * NN * NBAR, *salt = ct + B_BYTES + C2_BYTES;
    uint16_t st[NN * NBAR], bp[NN * NBAR], c[NBAR * NBAR], w[NBAR * NBAR], bpp[NN * NBAR], cc[NBAR * NBAR];
    uint8_t mu[MU], k[SS], key[SS];

    for (int i = 0; i < NN * NBAR; i++)
        st[i] = (uint16_t)(sk_st[2 * i] | sk_st[2 * i + 1] << 8);
    unpack16(bp, ct, NN * NBAR);
    unpack16(c, ct + B_BYTES, NBAR * NBAR);
    mul_bs(w, bp, st);
    for (int i = 0; i < NBAR * NBAR; i++)
        w[i] = (uint16_t)(c[i] - w[i]);
    decode(mu, w);

    encrypt(bpp, cc, k, pk, pkh, mu, salt);
    /* differ = all ones if the re-encryption doesn't give the ciphertext back, else 0; then key = k or s */
    uint16_t diff = 0;
    for (int i = 0; i < NN * NBAR; i++)
        diff |= bp[i] ^ bpp[i];
    for (int i = 0; i < NBAR * NBAR; i++)
        diff |= c[i] ^ cc[i];
    uint8_t differ = (uint8_t)(0u - ((0u - (uint32_t)diff) >> 31)); /* 0x00 or 0xff, no branch */
    for (int i = 0; i < SS; i++)
        key[i] = (uint8_t)((k[i] & ~differ) | (s[i] & differ));
    final_ss(ss, ct, key);

    explicit_bzero(st, sizeof st);
    explicit_bzero(w, sizeof w);
    explicit_bzero(mu, sizeof mu);
    explicit_bzero(k, sizeof k);
    explicit_bzero(key, sizeof key);
}
