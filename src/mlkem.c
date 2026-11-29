/* ML-KEM-1024 (FIPS 203), written for reading: each function follows the standard's algorithm of the same name
 * (numbers in the comments). Parameters (Table 2): n = 256, q = 3329, k = 4, eta1 = eta2 = 2, du = 11, dv = 5.
 * Hashes (section 4.1): H = SHA3-256, G = SHA3-512, J = SHAKE256 (32 bytes), PRF_eta(s, b) = SHAKE256(s || b),
 * XOF = SHAKE128.
 *
 * Coefficients are kept fully reduced, in [0, q). Reduction is Barrett's (a multiply and a shift, then a masked
 * subtraction), never % on secret values: a hardware divide's time can depend on its operands. Compress divides by
 * the constant q, which compilers turn into a multiply. */
#define _GNU_SOURCE
#include "mlkem.h"

#include "keccak.h"

#include <string.h>

#define Q 3329
#define K 4
#define ETA 2 /* eta1 = eta2 for ML-KEM-1024 */
#define DU 11
#define DV 5
#define POLY12 384 /* ByteEncode12 of one polynomial */

typedef struct {
    uint16_t c[256];
} poly;

/* r - q if that's non-negative, else r; r < 2q. Masked, no branch. */
static uint16_t csub(uint32_t r)
{
    uint32_t t = r - Q;
    return (uint16_t)(t + ((0u - (t >> 31)) & Q));
}

/* x mod q for any x < 2^32: t = floor(x m / 2^32) with m = floor(2^32 / q) is floor(x / q) or one less, so
 * x - t q < 2q, and one csub finishes */
static uint16_t reduce(uint32_t x)
{
    uint32_t t = (uint32_t)(((uint64_t)x * 1290167u) >> 32);
    return csub(x - t * Q);
}

static uint16_t mulq(uint16_t a, uint16_t b) { return reduce((uint32_t)a * b); }
static uint16_t addq(uint16_t a, uint16_t b) { return csub((uint32_t)a + b); }
static uint16_t subq(uint16_t a, uint16_t b) { return csub((uint32_t)a + Q - b); }

/* The two tables, computed with Python's pow(17, e, 3329); tests/test_pq.c recomputes both from the
 * definition (pnp_mlkem_check_tables), so a wrong entry fails the tests. */
/* zeta^BitRev7(i) mod q, zeta = 17: the NTT's twiddle factors (section 4.3) */
static const uint16_t zetas[128] = {
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
};

/* zeta^(2 BitRev7(i) + 1) mod q: MultiplyNTTs' factors (algorithm 11) */
static const uint16_t gammas[128] = {
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
};

/* 0 if both tables match their definitions and Barrett reduction agrees with % for every x < 2^24 (all it is
 * ever given: products of two reduced values are below q^2 < 2^24), else -1. For the tests. */
int pnp_mlkem_check_tables(void)
{
    for (uint32_t x = 0; x < (1u << 24); x++)
        if (reduce(x) != x % Q)
            return -1;
    for (unsigned i = 0; i < 128; i++) {
        unsigned r = 0;
        for (int b = 0; b < 7; b++)
            r |= ((i >> b) & 1) << (6 - b);
        uint32_t z = 1, g;
        for (unsigned e = 0; e < r; e++)
            z = z * 17 % Q; /* public values: % is fine here */
        g = z * z % Q * 17 % Q;
        if (zetas[i] != z || gammas[i] != g)
            return -1;
    }
    return 0;
}

/* Algorithm 9, NTT */
static void ntt(poly *f)
{
    unsigned i = 1;
    for (unsigned len = 128; len >= 2; len /= 2)
        for (unsigned start = 0; start < 256; start += 2 * len) {
            uint16_t zeta = zetas[i++];
            for (unsigned j = start; j < start + len; j++) {
                uint16_t t = mulq(zeta, f->c[j + len]);
                f->c[j + len] = subq(f->c[j], t);
                f->c[j] = addq(f->c[j], t);
            }
        }
}

/* Algorithm 10, NTT^-1 */
static void inv_ntt(poly *f)
{
    unsigned i = 127;
    for (unsigned len = 2; len <= 128; len *= 2)
        for (unsigned start = 0; start < 256; start += 2 * len) {
            uint16_t zeta = zetas[i--];
            for (unsigned j = start; j < start + len; j++) {
                uint16_t t = f->c[j];
                f->c[j] = addq(t, f->c[j + len]);
                f->c[j + len] = mulq(zeta, subq(f->c[j + len], t));
            }
        }
    for (int j = 0; j < 256; j++)
        f->c[j] = mulq(f->c[j], 3303); /* 128^-1 mod q */
}

/* Algorithms 11 and 12, MultiplyNTTs and BaseCaseMultiply: h += f g in the NTT domain (accumulating, since every
 * use is a sum of products) */
static void mul_acc(poly *h, const poly *f, const poly *g)
{
    for (int i = 0; i < 128; i++) {
        uint16_t a0 = f->c[2 * i], a1 = f->c[2 * i + 1], b0 = g->c[2 * i], b1 = g->c[2 * i + 1];
        uint16_t c0 = addq(mulq(a0, b0), mulq(mulq(a1, b1), gammas[i]));
        uint16_t c1 = addq(mulq(a0, b1), mulq(a1, b0));
        h->c[2 * i] = addq(h->c[2 * i], c0);
        h->c[2 * i + 1] = addq(h->c[2 * i + 1], c1);
    }
}

/* Algorithms 5 and 6, ByteEncode_d / ByteDecode_d: d bits per coefficient, least significant first. Decoding with
 * d = 12 reduces mod q (the standard's m = q); the encapsulation key check catches keys that needed it. */
static void byte_encode(uint8_t *out, const poly *f, unsigned d)
{
    memset(out, 0, 32 * d);
    for (unsigned i = 0; i < 256; i++)
        for (unsigned j = 0; j < d; j++) {
            unsigned bit = i * d + j;
            out[bit / 8] |= (uint8_t)(((f->c[i] >> j) & 1) << (bit % 8));
        }
}

static void byte_decode(poly *f, const uint8_t *in, unsigned d)
{
    for (unsigned i = 0; i < 256; i++) {
        uint32_t v = 0;
        for (unsigned j = 0; j < d; j++) {
            unsigned bit = i * d + j;
            v |= (uint32_t)((in[bit / 8] >> (bit % 8)) & 1) << j;
        }
        f->c[i] = d == 12 ? reduce(v) : (uint16_t)v;
    }
}

/* Compress_d(x) = round(2^d x / q) mod 2^d and Decompress_d(y) = round(q y / 2^d) (section 4.2.1) */
static void compress(poly *f, unsigned d)
{
    for (int i = 0; i < 256; i++)
        f->c[i] = (uint16_t)((((uint32_t)f->c[i] << d) + Q / 2) / Q & ((1u << d) - 1));
}

static void decompress(poly *f, unsigned d)
{
    for (int i = 0; i < 256; i++)
        f->c[i] = (uint16_t)(((uint32_t)f->c[i] * Q + (1u << (d - 1))) >> d);
}

/* Algorithm 7, SampleNTT: a uniform polynomial in the NTT domain from XOF(rho || j || i), by rejection (on public
 * data, so the branches are fine) */
static void sample_ntt(poly *a, const uint8_t rho[32], uint8_t j, uint8_t i)
{
    struct pnp_keccak s;
    uint8_t c[3], ji[2] = {j, i};
    pnp_shake128_init(&s);
    pnp_keccak_absorb(&s, rho, 32);
    pnp_keccak_absorb(&s, ji, 2);
    unsigned n = 0;
    while (n < 256) {
        pnp_keccak_squeeze(&s, c, 3);
        uint16_t d1 = (uint16_t)(c[0] | (c[1] & 0x0f) << 8), d2 = (uint16_t)(c[1] >> 4 | c[2] << 4);
        if (d1 < Q)
            a->c[n++] = d1;
        if (d2 < Q && n < 256)
            a->c[n++] = d2;
    }
}

/* Algorithm 8, SamplePolyCBD_eta with eta = 2, from PRF_eta(sigma, b) = SHAKE256(sigma || b, 64 eta bytes): each
 * coefficient is (two bits summed) - (two bits summed), bits taken least significant first */
static void sample_cbd(poly *f, const uint8_t sigma[32], uint8_t b)
{
    uint8_t in[33], buf[64 * ETA];
    memcpy(in, sigma, 32);
    in[32] = b;
    pnp_shake256(buf, sizeof buf, in, sizeof in);
    for (unsigned i = 0; i < 256; i++) {
        unsigned bits = (unsigned)(buf[i / 2] >> (4 * (i & 1))) & 0xf; /* 4 bits = 2 eta per coefficient */
        uint16_t x = (uint16_t)((bits & 1) + ((bits >> 1) & 1)), y = (uint16_t)(((bits >> 2) & 1) + ((bits >> 3) & 1));
        f->c[i] = subq(x, y);
    }
    explicit_bzero(in, sizeof in);
    explicit_bzero(buf, sizeof buf);
}

/* Algorithm 14, K-PKE.Encrypt: c = c1 || c2 for message m with randomness r */
static void pke_encrypt(uint8_t ct[PNP_MLKEM_CT], const uint8_t ek[PNP_MLKEM_PK], const uint8_t m[32],
                        const uint8_t r[32])
{
    poly t[K], y[K], u[K], v, e2, mu, a;
    const uint8_t *rho = ek + K * POLY12;
    uint8_t n = 0;
    for (int i = 0; i < K; i++)
        byte_decode(&t[i], ek + i * POLY12, 12);
    for (int i = 0; i < K; i++) {
        sample_cbd(&y[i], r, n++);
        ntt(&y[i]);
    }
    memset(u, 0, sizeof u);
    for (int i = 0; i < K; i++) {
        /* u_i = NTT^-1(sum_j A[j][i] y_j) + e1_i: A transposed, so A[j][i] = SampleNTT(rho || i || j) */
        for (int j = 0; j < K; j++) {
            sample_ntt(&a, rho, (uint8_t)i, (uint8_t)j);
            mul_acc(&u[i], &a, &y[j]);
        }
    }
    for (int i = 0; i < K; i++) {
        poly e1;
        sample_cbd(&e1, r, n++);
        inv_ntt(&u[i]);
        for (int c = 0; c < 256; c++)
            u[i].c[c] = addq(u[i].c[c], e1.c[c]);
        explicit_bzero(&e1, sizeof e1);
    }
    sample_cbd(&e2, r, n++);
    memset(&v, 0, sizeof v);
    for (int i = 0; i < K; i++)
        mul_acc(&v, &t[i], &y[i]);
    inv_ntt(&v);
    byte_decode(&mu, m, 1);
    decompress(&mu, 1);
    for (int c = 0; c < 256; c++)
        v.c[c] = addq(addq(v.c[c], e2.c[c]), mu.c[c]);
    for (int i = 0; i < K; i++) {
        compress(&u[i], DU);
        byte_encode(ct + i * 32 * DU, &u[i], DU);
    }
    compress(&v, DV);
    byte_encode(ct + K * 32 * DU, &v, DV);
    explicit_bzero(y, sizeof y);
    explicit_bzero(&e2, sizeof e2);
    explicit_bzero(&mu, sizeof mu);
    explicit_bzero(&v, sizeof v);
}

/* Algorithm 15, K-PKE.Decrypt */
static void pke_decrypt(uint8_t m[32], const uint8_t dk_pke[K * POLY12], const uint8_t ct[PNP_MLKEM_CT])
{
    poly u, s, w, v;
    memset(&w, 0, sizeof w);
    for (int i = 0; i < K; i++) {
        byte_decode(&u, ct + i * 32 * DU, DU);
        decompress(&u, DU);
        ntt(&u);
        byte_decode(&s, dk_pke + i * POLY12, 12);
        mul_acc(&w, &s, &u);
    }
    inv_ntt(&w);
    byte_decode(&v, ct + K * 32 * DU, DV);
    decompress(&v, DV);
    for (int c = 0; c < 256; c++)
        w.c[c] = subq(v.c[c], w.c[c]);
    compress(&w, 1);
    byte_encode(m, &w, 1);
    explicit_bzero(&s, sizeof s);
    explicit_bzero(&w, sizeof w);
}

void pnp_mlkem_keygen(uint8_t pk[PNP_MLKEM_PK], uint8_t sk[PNP_MLKEM_SK], const uint8_t rnd[PNP_MLKEM_KEYGEN_RND])
{
    /* Algorithm 16, ML-KEM.KeyGen_internal, with algorithm 13, K-PKE.KeyGen */
    uint8_t din[33], g[64];
    memcpy(din, rnd, 32);
    din[32] = K; /* (rho, sigma) = G(d || k): k binds the parameter set */
    pnp_sha3_512(g, din, sizeof din);
    const uint8_t *rho = g, *sigma = g + 32;
    poly s[K], t[K], a, e;
    uint8_t n = 0;
    for (int i = 0; i < K; i++) {
        sample_cbd(&s[i], sigma, n++);
        ntt(&s[i]);
    }
    memset(t, 0, sizeof t);
    for (int i = 0; i < K; i++) {
        for (int j = 0; j < K; j++) {
            sample_ntt(&a, rho, (uint8_t)j, (uint8_t)i); /* A[i][j] = SampleNTT(rho || j || i) */
            mul_acc(&t[i], &a, &s[j]);
        }
    }
    for (int i = 0; i < K; i++) {
        sample_cbd(&e, sigma, n++);
        ntt(&e);
        for (int c = 0; c < 256; c++)
            t[i].c[c] = addq(t[i].c[c], e.c[c]);
    }
    for (int i = 0; i < K; i++) {
        byte_encode(pk + i * POLY12, &t[i], 12);
        byte_encode(sk + i * POLY12, &s[i], 12);
    }
    memcpy(pk + K * POLY12, rho, 32);
    /* dk = dk_pke || ek || H(ek) || z */
    memcpy(sk + K * POLY12, pk, PNP_MLKEM_PK);
    pnp_sha3_256(sk + K * POLY12 + PNP_MLKEM_PK, pk, PNP_MLKEM_PK);
    memcpy(sk + K * POLY12 + PNP_MLKEM_PK + 32, rnd + 32, 32);
    explicit_bzero(din, sizeof din);
    explicit_bzero(g, sizeof g);
    explicit_bzero(s, sizeof s);
    explicit_bzero(&e, sizeof e);
}

int pnp_mlkem_encaps(uint8_t ct[PNP_MLKEM_CT], uint8_t ss[PNP_MLKEM_SS], const uint8_t pk[PNP_MLKEM_PK],
                     const uint8_t rnd[PNP_MLKEM_ENCAPS_RND])
{
    /* encapsulation key check: re-encoding the decoded t gives the same bytes, so every coefficient was < q */
    uint8_t enc[POLY12];
    for (int i = 0; i < K; i++) {
        poly t;
        byte_decode(&t, pk + i * POLY12, 12);
        byte_encode(enc, &t, 12);
        if (memcmp(enc, pk + i * POLY12, POLY12))
            return -1;
    }
    /* Algorithm 17, ML-KEM.Encaps_internal: (K, r) = G(m || H(ek)) */
    uint8_t gin[64], g[64];
    memcpy(gin, rnd, 32);
    pnp_sha3_256(gin + 32, pk, PNP_MLKEM_PK);
    pnp_sha3_512(g, gin, sizeof gin);
    pke_encrypt(ct, pk, rnd, g + 32);
    memcpy(ss, g, 32);
    explicit_bzero(gin, sizeof gin);
    explicit_bzero(g, sizeof g);
    return 0;
}

int pnp_mlkem_decaps(uint8_t ss[PNP_MLKEM_SS], const uint8_t ct[PNP_MLKEM_CT], const uint8_t sk[PNP_MLKEM_SK])
{
    const uint8_t *dk_pke = sk, *ek = sk + K * POLY12, *h = ek + PNP_MLKEM_PK, *z = h + 32;
    /* decapsulation key check: the stored H(ek) matches */
    uint8_t hh[32];
    pnp_sha3_256(hh, ek, PNP_MLKEM_PK);
    if (memcmp(hh, h, 32))
        return -1;
    /* Algorithm 18, ML-KEM.Decaps_internal */
    uint8_t gin[64], g[64], kbar[32], ct2[PNP_MLKEM_CT];
    pke_decrypt(gin, dk_pke, ct);
    memcpy(gin + 32, h, 32);
    pnp_sha3_512(g, gin, sizeof gin); /* (K', r') = G(m' || h) */
    struct pnp_keccak s;              /* K-bar = J(z || c) */
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, z, 32);
    pnp_keccak_absorb(&s, ct, PNP_MLKEM_CT);
    pnp_keccak_squeeze(&s, kbar, 32);
    pnp_keccak_wipe(&s);
    pke_encrypt(ct2, ek, gin, g + 32);
    /* differ = 0xff if the re-encryption doesn't give c back, else 0; then K' or K-bar, by mask */
    uint8_t diff = 0;
    for (int i = 0; i < PNP_MLKEM_CT; i++)
        diff |= ct[i] ^ ct2[i];
    uint8_t differ = (uint8_t)(0u - ((0u - (uint32_t)diff) >> 31));
    for (int i = 0; i < 32; i++)
        ss[i] = (uint8_t)((g[i] & ~differ) | (kbar[i] & differ));
    explicit_bzero(gin, sizeof gin);
    explicit_bzero(g, sizeof g);
    explicit_bzero(kbar, sizeof kbar);
    return 0;
}
