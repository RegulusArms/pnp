/* HQC-256 (the HQC team's HQC-5), written for reading. Parameters: n = 57,637 (a prime with X^n - 1 = (X - 1) times
 * an irreducible), vectors live in R = GF(2)[X] / (X^n - 1); the code C is a shortened Reed-Solomon code [90, 32, 59]
 * over GF(2^8) (corrects t = 29 wrong bytes) whose every byte is then sent as a Reed-Muller RM(1, 7) codeword [128, 8,
 * 64] repeated 5 times, 90 x 640 = 57,600 bits (n1 n2'); the last l = 37 bits of a vector are cut off (Truncate)
 * where C meets R. Weights: omega = 132 (x, y), omega_r = omega_e = 150 (r1, r2, e). The scheme:
 *
 *   PKE.Keygen(seed): seed_dk || seed_ek = I(seed); y, x = two fixed-weight vectors from XOF(seed_dk) (rejection
 *     sampling, uniform); h = a random vector from XOF(seed_ek); s = x + h y. ek = seed_ek || s, dk = seed_dk.
 *   PKE.Encrypt(ek, m, theta): r2, e, r1 = fixed-weight vectors from XOF(theta) (Lemire's sampling, no rejection,
 *     slightly biased: the specification's section 6.2.3 shows the bias costs nothing measurable);
 *     u = r1 + h r2, v = C.Encode(m) + Truncate(s r2 + e).
 *   PKE.Decrypt(dk, u, v): m = C.Decode(v - Truncate(u y)). It works because v - u y = C.Encode(m) + x r2 - r1 y + e,
 *     an error of low weight.
 *   KEM.Keygen(seed_KEM): seed_PKE = XOF(seed_KEM || 32); ek = PKE's ek; dk = seed_KEM.
 *   KEM.Encaps(ek; m, salt): K || theta = G(H(ek) || m || salt); c = PKE.Encrypt(ek, m, theta) || salt.
 *   KEM.Decaps(dk, c): seed_PKE || sigma = XOF(dk || 32); rebuild the key pair; m' = PKE.Decrypt; K' || theta' =
 *     G(H(ek) || m' || salt); if PKE.Encrypt(ek, m', theta') || salt equals c, K', else J(H(ek) || sigma || c).
 *
 * G, I = SHA3-512 and H, J = SHA3-256 of their input followed by one domain byte (0, 2, 1, 3); XOF = SHAKE256. The
 * byte 32 after seed_KEM is in the reference implementation (xof_init_dom_sep(..., PARAM_K)), not in the
 * specification's text, which writes XOF.Init(seed_KEM): pnp follows the reference, whose known-answer tests it
 * matches (docs/research.md "HQC").
 *
 * Secret-dependent work is done with masks, not branches or secret-indexed memory: the multiplication is carry-less
 * and branch-free (Karatsuba over a bit-by-bit 64 x 64 product), the field's multiplication is shift-and-add, the
 * decoders run the same steps whatever they find. Only rejection sampling of x and y branches on the XOF's output
 * (whether a candidate was below the threshold or already taken), as the specification's SampleSupport1 does; it
 * reveals how many candidates were drawn, not which were kept. Key generation runs once per key; decapsulation
 * reruns it from seed_KEM, so a timing view of it would show the same count every time for one key. */
#define _GNU_SOURCE
#include "hqc.h"

#include "keccak.h"

#include <string.h>
#include <sys/mman.h>

#define N 57637
#define N1 90           /* Reed-Solomon length (bytes) */
#define K 32            /* Reed-Solomon dimension (bytes): the message m */
#define T 29            /* Reed-Solomon correction capacity */
#define RM_COPIES 5     /* each byte's RM(1, 7) codeword is repeated this often */
#define N1N2 57600      /* bits in a codeword of C */
#define OMEGA 132
#define OMEGA_R 150
#define OMEGA_E 150
#define SEED 32
#define SALT 16
#define NBYTES 7205     /* ceil(n / 8) */
#define CBYTES 7200     /* n1 n2' / 8 */
#define WORDS 901       /* ceil(n / 64) */
#define THRESHOLD 16772367 /* 291 n, the largest multiple of n below 2^24: SampleSupport1 rejects from here up */

/* ---- Hashes (the specification's Table 3) */

static void hash_dom(uint8_t *out, size_t outlen, uint8_t dom, const void *a, size_t na, const void *b, size_t nb,
                     const void *c, size_t nc, const void *d, size_t nd)
{
    struct pnp_keccak s;
    pnp_keccak_init(&s, outlen == 64 ? PNP_SHA3_512_RATE : PNP_SHA3_256_RATE, 0x06);
    pnp_keccak_absorb(&s, a, na);
    pnp_keccak_absorb(&s, b, nb);
    pnp_keccak_absorb(&s, c, nc);
    pnp_keccak_absorb(&s, d, nd);
    pnp_keccak_absorb(&s, &dom, 1);
    pnp_keccak_squeeze(&s, out, outlen);
    pnp_keccak_wipe(&s);
}
#define DOM_G 0
#define DOM_H 1
#define DOM_I 2
#define DOM_J 3

static void xof_init(struct pnp_keccak *s, const uint8_t seed[SEED])
{
    pnp_shake256_init(s);
    pnp_keccak_absorb(s, seed, SEED);
}

/* ---- Vectors of R: n bits, little-endian, in WORDS 64-bit words (the top 27 bits of the last are always 0) */

typedef uint64_t vec[WORDS];

static void vec_load(uint64_t *v, size_t words, const uint8_t *b, size_t nbytes)
{
    memset(v, 0, words * 8);
    for (size_t i = 0; i < nbytes; i++)
        v[i / 8] |= (uint64_t)b[i] << (8 * (i % 8));
}

static void vec_store(uint8_t *b, size_t nbytes, const uint64_t *v)
{
    for (size_t i = 0; i < nbytes; i++)
        b[i] = (uint8_t)(v[i / 8] >> (8 * (i % 8)));
}

/* SampleVect: n random bits from the XOF (its last byte masked to the 5 bits that are below n) */
static void sample_vect(struct pnp_keccak *x, uint64_t *v)
{
    uint8_t b[NBYTES];
    pnp_keccak_squeeze(x, b, sizeof b);
    b[NBYTES - 1] &= 0x1f;
    vec_load(v, WORDS, b, NBYTES);
}

/* 1 if a == b, else 0, without a branch */
static uint32_t eq32(uint32_t a, uint32_t b)
{
    uint32_t d = a ^ b;
    return 1 ^ ((d | (0u - d)) >> 31);
}

/* x mod n for x < 2^24, by Barrett reduction: q = floor(x mu / 2^32) with mu = floor(2^32 / n) is the quotient or
 * one less, so one masked subtraction finishes it (a division instruction can take a value-dependent time) */
static uint32_t mod_n(uint32_t x)
{
    uint32_t q = (uint32_t)(((uint64_t)x * 74517u) >> 32), r = x - q * N;
    r -= N & (0u - (uint32_t)((r - N) >> 31 ^ 1));
    return r;
}

/* ComputeVectorFromSupport: v = the vector with ones at the w positions given. Each word is built by looking at
 * every position (a mask for "is it in this word"), so no memory access depends on a secret position. */
static void from_support(uint64_t *v, const uint32_t *sup, int w)
{
    for (size_t i = 0; i < WORDS; i++) {
        uint64_t word = 0;
        for (int j = 0; j < w; j++)
            word |= ((uint64_t)1 << (sup[j] & 63)) & (0 - (uint64_t)eq32(sup[j] >> 6, (uint32_t)i));
        v[i] = word;
    }
}

/* SampleFixedWeightVect$ (SampleSupport1): 24-bit candidates, the ones at or above 291 n rejected so that
 * candidate mod n is uniform, and one already taken drawn again. Whether a candidate is kept is a branch-free mask;
 * the loop runs until w are kept. */
static void sample_fixed1(struct pnp_keccak *x, uint64_t *v, int w)
{
    uint32_t sup[OMEGA] = {0}; /* zeroed: the analyzers can't see that w > 0 */
    for (int i = 0; i < w;) {
        uint8_t b[3];
        pnp_keccak_squeeze(x, b, 3);
        uint32_t c = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16;
        uint32_t keep = (c - THRESHOLD) >> 31; /* c < 291 n */
        c = mod_n(c);
        uint32_t taken = 0;
        for (int j = 0; j < i; j++)
            taken |= eq32(sup[j], c);
        sup[i] = c;
        i += (int)(keep & (taken ^ 1));
        explicit_bzero(b, sizeof b);
    }
    from_support(v, sup, w);
    explicit_bzero(sup, sizeof sup);
}

/* SampleFixedWeightVect (SampleSupport2, which the specification takes from Algorithm 5 of its reference [41]):
 * position i = i + floor(r_i (n - i) / 2^32) for a 32-bit r_i (in [i, n)); then from the second-to-last down, a
 * position equal to any later one is replaced by i, which no later position can be (each later position j was either
 * drawn in [j, n) or replaced by j, and j > i). */
static void sample_fixed2(struct pnp_keccak *x, uint64_t *v, int w)
{
    uint8_t b[4 * OMEGA_R];
    uint32_t sup[OMEGA_R] = {0};
    pnp_keccak_squeeze(x, b, 4 * (size_t)w);
    for (int i = 0; i < w; i++) {
        uint64_t r = (uint64_t)b[4 * i] | (uint64_t)b[4 * i + 1] << 8 | (uint64_t)b[4 * i + 2] << 16 |
                     (uint64_t)b[4 * i + 3] << 24;
        sup[i] = (uint32_t)i + (uint32_t)((r * (uint64_t)(N - i)) >> 32);
    }
    for (int i = w - 2; i >= 0; i--) {
        uint32_t dup = 0;
        for (int j = i + 1; j < w; j++)
            dup |= eq32(sup[j], sup[i]);
        uint32_t m = 0u - dup;
        sup[i] = (m & (uint32_t)i) | (~m & sup[i]);
    }
    from_support(v, sup, w);
    explicit_bzero(b, sizeof b);
    explicit_bzero(sup, sizeof sup);
}

/* ---- Multiplication in R */

/* the 128-bit carry-less product of two words: a shifted copy of a for every bit of b that is set, chosen by a mask
 * (a lookup table indexed by bits of b would make memory access depend on secret bits) */
static void clmul64(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi)
{
    uint64_t l = a & (0 - (b & 1)), h = 0;
    for (int k = 1; k < 64; k++) {
        uint64_t m = 0 - ((b >> k) & 1);
        l ^= (a << k) & m;
        h ^= (a >> (64 - k)) & m;
    }
    *lo = l, *hi = h;
}

/* r (2n words) = a b (n words each) in GF(2)[X], schoolbook */
static void mul_school(uint64_t *r, const uint64_t *a, const uint64_t *b, size_t n)
{
    memset(r, 0, 2 * n * 8);
    for (size_t i = 0; i < n; i++)
        for (size_t j = 0; j < n; j++) {
            uint64_t lo, hi;
            clmul64(a[i], b[j], &lo, &hi);
            r[i + j] ^= lo;
            r[i + j + 1] ^= hi;
        }
}

/* r (2n words) = a b by Karatsuba: with a = a0 + X^64m a1 (m = n/2 words low, h = n - m high, h >= m) and b alike,
 * a b = a0 b0 + X^64m ((a0 + a1)(b0 + b1) - a0 b0 - a1 b1) + X^128m a1 b1, three half-size products instead of
 * four. ws holds 4h words for this level and what the levels below need: KWS words in all for n = WORDS (4 x 451 +
 * 4 x 226 + 4 x 113 + 4 x 57 + 4 x 29 + 4 x 15 = 3,564; below 16 words the schoolbook takes over). */
#define KWS 3564
static void mul_kara(uint64_t *r, const uint64_t *a, const uint64_t *b, size_t n, uint64_t *ws)
{
    if (n <= 16) {
        mul_school(r, a, b, n);
        return;
    }
    size_t m = n / 2, h = n - m;
    uint64_t *sa = ws, *sb = ws + h, *z1 = ws + 2 * h, *rest = ws + 4 * h;
    mul_kara(r, a, b, m, rest);                 /* a0 b0 into r[0, 2m) */
    mul_kara(r + 2 * m, a + m, b + m, h, rest); /* a1 b1 into r[2m, 2n) */
    for (size_t i = 0; i < h; i++) {
        sa[i] = (i < m ? a[i] : 0) ^ a[m + i];
        sb[i] = (i < m ? b[i] : 0) ^ b[m + i];
    }
    mul_kara(z1, sa, sb, h, rest);
    for (size_t i = 0; i < 2 * h; i++) /* the middle term, before r changes */
        z1[i] ^= (i < 2 * m ? r[i] : 0) ^ r[2 * m + i];
    for (size_t i = 0; i < 2 * h; i++)
        r[m + i] ^= z1[i];
}

struct mulws {
    uint64_t prod[2 * WORDS];
    uint64_t kws[KWS];
};

/* o = a b in R: the full product, then the bits from n up folded back (X^n = 1). a and b must be below degree n. */
static void vec_mul(uint64_t *o, const uint64_t *a, const uint64_t *b, struct mulws *w)
{
    mul_kara(w->prod, a, b, WORDS, w->kws);
    const int sh = N % 64; /* 37: bit n is bit 37 of word 900 */
    for (size_t i = 0; i < WORDS; i++)
        o[i] = w->prod[i] ^ (w->prod[i + WORDS - 1] >> sh) ^ (w->prod[i + WORDS] << (64 - sh));
    o[WORDS - 1] &= ((uint64_t)1 << sh) - 1;
}

/* Truncate: keep the first n1 n2' bits */
static void vec_truncate(uint64_t *v)
{
    v[N1N2 / 64] &= ((uint64_t)1 << (N1N2 % 64)) - 1;
    for (size_t i = N1N2 / 64 + 1; i < WORDS; i++)
        v[i] = 0;
}

/* ---- GF(2^8) = GF(2)[X] / (X^8 + X^4 + X^3 + X + 1), alpha = X + 1 (0x03) */

/* shift-and-add (each step adds a shifted copy of a or nothing, by multiplying with one bit of b), then the bits
 * above 7 folded back with the modulus 0x11b */
static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint32_t r = 0;
    for (int i = 0; i < 8; i++)
        r ^= (uint32_t)a * (b & (1u << i));
    for (int i = 14; i >= 8; i--)
        r ^= ((r >> i) & 1) * (0x11bu << (i - 8));
    return (uint8_t)r;
}

/* a^-1 = a^254 (and 0 for 0); the exponent is public, so square-and-multiply may branch on its bits */
static uint8_t gf_inv(uint8_t a)
{
    uint8_t r = 1;
    for (int i = 7; i >= 0; i--) {
        r = gf_mul(r, r);
        if ((254 >> i) & 1)
            r = gf_mul(r, a);
    }
    return r;
}

/* alpha^0 .. alpha^254: only ever indexed by public numbers (powers fixed by the code's positions) */
static void gf_powers(uint8_t e[255])
{
    e[0] = 1;
    for (int i = 1; i < 255; i++)
        e[i] = gf_mul(e[i - 1], 0x03);
}

/* 0xff if a != 0, else 0 */
static uint8_t nz8(uint8_t a) { return (uint8_t)(0u - (((uint32_t)a + 0xff) >> 8)); }

/* ---- Reed-Solomon [90, 32, 59]: systematic, parity bytes first, then the message (the specification's 3.5.2) */

/* the generator polynomial (X + alpha)...(X + alpha^58), lowest coefficient first (the specification's g5;
 * pnp_hqc_check_tables recomputes it) */
static const uint8_t RS_G[2 * T + 1] = {
    35,  203, 35,  52,  165, 121, 125, 73,  136, 42,  235, 82,  232, 122, 67,  98,  51,  188, 230, 82,
    164, 117, 103, 184, 209, 218, 244, 181, 122, 10,  25,  138, 216, 182, 225, 145, 100, 244, 5,   142,
    213, 238, 15,  150, 59,  28,  244, 222, 252, 85,  125, 59,  52,  215, 180, 34,  173, 208, 1};

/* RS.Encode: the remainder of X^58 m(X) divided by g, with an LFSR */
void pnp_hqc_rs_encode(uint8_t cw[N1], const uint8_t msg[K])
{
    memset(cw, 0, N1);
    for (int i = 0; i < K; i++) {
        uint8_t gate = msg[K - 1 - i] ^ cw[N1 - K - 1];
        for (int j = N1 - K - 1; j > 0; j--)
            cw[j] = cw[j - 1] ^ gf_mul(gate, RS_G[j]);
        cw[0] = gf_mul(gate, RS_G[0]);
    }
    memcpy(cw + N1 - K, msg, K);
}

/* p(x) for p of degree deg, with x's powers given (xp[j] = x^j) */
static uint8_t poly_at(const uint8_t *p, int deg, const uint8_t *xp)
{
    uint8_t r = p[0];
    for (int j = 1; j <= deg; j++)
        r ^= gf_mul(p[j], xp[j]);
    return r;
}

/* RS.Decode: syndromes, the error locator sigma by Berlekamp-Massey, then for each message byte (code position
 * 58 + i) whether sigma vanishes at alpha^-(58 + i), and if so the error's value by Forney's formula, z(b) / sigma_odd(b).
 * Like the specification's, it returns its best effort and signals no failure (a wrong message is caught by the
 * KEM's re-encryption). Every step runs in full, whatever the syndromes are: Berlekamp-Massey's choices (does the
 * discrepancy vanish, does the degree grow) are masks, and the loops' bounds are public numbers. */
void pnp_hqc_rs_decode(uint8_t msg[K], const uint8_t cw[N1])
{
    uint8_t e[255], s[2 * T];
    gf_powers(e);
    for (int i = 0; i < 2 * T; i++) { /* S_i+1 = cw(alpha^(i+1)) */
        uint8_t r = cw[0];
        for (int j = 1; j < N1; j++)
            r ^= gf_mul(cw[j], e[((i + 1) * j) % 255]);
        s[i] = r;
    }

    /* Berlekamp-Massey, as the reference implementation writes it: xs = X^(mu - rho) sigma_rho, kept shifted, where
     * rho is the last step whose discrepancy d_rho was nonzero and grew the degree; each step adds
     * (d_mu / d_rho) xs to sigma (nothing when d_mu = 0) */
    uint8_t sigma[T + 1] = {1}, smu[T + 1], xs[T + 1] = {0, 1};
    int32_t deg = 0, deg_rho = 0, rho = -1;
    uint8_t d_rho = 1, d_mu = s[0];
    for (int mu = 0; mu < 2 * T; mu++) {
        memcpy(smu, sigma, sizeof smu);
        int32_t deg_mu = deg;
        uint8_t q = gf_mul(d_mu, gf_inv(d_rho));
        for (int i = 1; i <= T; i++)
            sigma[i] ^= gf_mul(q, xs[i]);
        int32_t deg_x = mu - rho + deg_rho;
        uint32_t grow = (uint32_t)(deg_mu - deg_x) >> 31; /* deg_mu < deg_x */
        uint32_t p = (0u - grow) & (uint32_t)(int32_t)(int8_t)nz8(d_mu); /* promote: all ones or 0 */
        deg = (int32_t)(((uint32_t)deg_x & p) | ((uint32_t)deg & ~p));
        for (int i = T; i > 0; i--)
            xs[i] = (uint8_t)((smu[i - 1] & p) | (xs[i - 1] & ~p));
        xs[0] = 0;
        deg_rho = (int32_t)(((uint32_t)deg_mu & p) | ((uint32_t)deg_rho & ~p));
        rho = (int32_t)(((uint32_t)mu & p) | ((uint32_t)rho & ~p));
        d_rho = (uint8_t)((d_mu & p) | (d_rho & ~p));
        if (mu + 1 < 2 * T) { /* the next discrepancy */
            d_mu = s[mu + 1];
            for (int i = 1; i <= mu + 1 && i <= T; i++)
                d_mu ^= gf_mul(sigma[i], s[mu + 1 - i]);
        }
    }

    /* z(X) = 1 + (S1 + sigma1) X + (S2 + sigma1 S1 + sigma2) X^2 + ..., and sigma's odd part */
    uint8_t z[T + 1] = {1}, sodd[T + 1] = {0};
    for (int i = 0; i < T; i++) {
        uint8_t c = s[i] ^ sigma[i + 1];
        for (int j = 0; j < i; j++)
            c ^= gf_mul(sigma[j + 1], s[i - 1 - j]);
        z[i + 1] = c;
    }
    for (int i = 1; i <= T; i += 2)
        sodd[i] = sigma[i];

    for (int i = 0; i < K; i++) {
        int pos = N1 - K + i;
        uint8_t bp[T + 1]; /* (alpha^-pos)^j */
        for (int j = 0; j <= T; j++)
            bp[j] = e[(255 - pos * j % 255) % 255];
        uint8_t err = (uint8_t)~nz8(poly_at(sigma, T, bp));
        uint8_t num = poly_at(z, T, bp), den = poly_at(sodd, T, bp);
        uint8_t fix = gf_mul(num, gf_inv(den)) & err & nz8(den);
        msg[i] = cw[pos] ^ fix;
    }
    explicit_bzero(s, sizeof s);
    explicit_bzero(sigma, sizeof sigma);
    explicit_bzero(smu, sizeof smu);
    explicit_bzero(xs, sizeof xs);
    explicit_bzero(z, sizeof z);
    explicit_bzero(sodd, sizeof sodd);
    explicit_bzero(&d_mu, sizeof d_mu);
    explicit_bzero(&d_rho, sizeof d_rho);
}

/* ---- Duplicated Reed-Muller RM(1, 7) x 5 (the specification's 3.5.3) */

/* the generator matrix, one 16-byte row per message bit, bit 7 first (row 0 is all ones) */
static const uint8_t RM_ROW_BYTE[8][2] = { /* a row's bytes: [0] for byte j with the row's selector bit clear, [1] set */
    {0xff, 0xff}, {0x00, 0xff}, {0x00, 0xff}, {0x00, 0xff}, {0x00, 0xff}, {0x0f, 0x0f}, {0x33, 0x33}, {0x55, 0x55}};

/* RM.Encode of one byte: row i (for message bit 7 - i) is added when that bit is set. Rows 1-4 are 0x00 or 0xff by
 * bit 3 - (i - 1) of the byte's index j (rows of 8, 4, 2, 1 equal bytes); rows 5-7 are the same in every byte. */
static void rm_encode(uint8_t out[16], uint8_t m)
{
    for (int j = 0; j < 16; j++) {
        uint8_t c = 0;
        for (int i = 0; i < 8; i++) {
            uint8_t sel = (uint8_t)(i >= 1 && i <= 4 ? (j >> (4 - i)) & 1 : 0);
            uint8_t row = RM_ROW_BYTE[i][sel];
            c ^= row & (uint8_t)(0u - ((m >> (7 - i)) & 1));
        }
        out[j] = c;
    }
}

/* C.Encode: Reed-Solomon, then each of the 90 bytes as 5 copies of its 16-byte RM codeword */
static void code_encode(uint8_t out[CBYTES], const uint8_t msg[K])
{
    uint8_t cw[N1];
    pnp_hqc_rs_encode(cw, msg);
    for (int i = 0; i < N1; i++) {
        rm_encode(out + 80 * i, cw[i]);
        for (int c = 1; c < RM_COPIES; c++)
            memcpy(out + 80 * i + 16 * c, out + 80 * i, 16);
    }
    explicit_bzero(cw, sizeof cw);
}

/* dRM.Decode of one 80-byte block: count the ones at each of the 128 positions over the 5 copies (position 8j + k
 * is bit 7 - k of byte j), apply the Hadamard transform, correct coefficient 0 for using {0, 1} rather than {-1, 1},
 * then take the position of the largest magnitude (the first one on a tie) and, if that coefficient is positive,
 * set bit 7. The search is masks, not branches. */
static uint8_t rm_decode(const uint8_t in[80])
{
    int32_t a[128], b[128];
    for (int p = 0; p < 128; p++) {
        int32_t sum = 0;
        for (int c = 0; c < RM_COPIES; c++)
            sum += (in[16 * c + p / 8] >> (7 - p % 8)) & 1;
        a[p] = sum;
    }
    int32_t *src = a, *dst = b;
    for (int stage = 0; stage < 7; stage++) {
        for (int i = 0; i < 64; i++) {
            dst[i] = src[2 * i] + src[2 * i + 1];
            dst[i + 64] = src[2 * i] - src[2 * i + 1];
        }
        int32_t *t = src;
        src = dst, dst = t;
    }
    src[0] -= 64 * RM_COPIES;
    int32_t peak = 0, val = 0, pos = 0;
    for (int i = 0; i < 128; i++) {
        int32_t t = src[i], sgn = -(int32_t)((uint32_t)t >> 31), mag = (t ^ sgn) - sgn;
        int32_t gt = -(int32_t)((uint32_t)(peak - mag) >> 31); /* mag > peak: all ones */
        peak = (mag & gt) | (peak & ~gt);
        val = (t & gt) | (val & ~gt);
        pos = (i & gt) | (pos & ~gt);
    }
    pos |= 128 & -(int32_t)((uint32_t)(0 - val) >> 31); /* val > 0 */
    explicit_bzero(a, sizeof a);
    explicit_bzero(b, sizeof b);
    explicit_bzero(&val, sizeof val);
    return (uint8_t)pos;
}

static void code_decode(uint8_t msg[K], const uint8_t in[CBYTES])
{
    uint8_t cw[N1];
    for (int i = 0; i < N1; i++)
        cw[i] = rm_decode(in + 80 * i);
    pnp_hqc_rs_decode(msg, cw);
    explicit_bzero(cw, sizeof cw);
}

/* ---- HQC-PKE and HQC-KEM */

/* the working memory: about 160 KiB of vectors and products, too much for the stack window main() locks (main.c
 * lock_stack), so in a mapping of its own: kept out of core dumps, locked when the limit allows, wiped and unmapped
 * after each call */
struct ws {
    vec h, s, x, y, r1, r2, e, u, v, t, u2, v2;
    struct mulws mw;
    uint8_t ek[PNP_HQC_PK], cv[CBYTES], ct2[PNP_HQC_CT];
};

static struct ws *ws_get(void)
{
    void *p = mmap(NULL, sizeof(struct ws), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return NULL;
    madvise(p, sizeof(struct ws), MADV_DONTDUMP);
    mlock(p, sizeof(struct ws));
    return p;
}

static void ws_put(struct ws *w)
{
    explicit_bzero(w, sizeof *w);
    munmap(w, sizeof *w);
}

/* PKE.Keygen: w->ek = seed_ek || s; seed_dk returned (y is rederived from it when decrypting) */
static void pke_keygen(struct ws *w, uint8_t seed_dk[SEED], const uint8_t seed[SEED])
{
    uint8_t sd[2 * SEED];
    struct pnp_keccak x;
    hash_dom(sd, 64, DOM_I, seed, SEED, NULL, 0, NULL, 0, NULL, 0);
    xof_init(&x, sd);
    sample_fixed1(&x, w->y, OMEGA);
    sample_fixed1(&x, w->x, OMEGA);
    xof_init(&x, sd + SEED);
    sample_vect(&x, w->h);
    vec_mul(w->s, w->h, w->y, &w->mw);
    for (size_t i = 0; i < WORDS; i++)
        w->s[i] ^= w->x[i];
    memcpy(w->ek, sd + SEED, SEED);
    vec_store(w->ek + SEED, NBYTES, w->s);
    memcpy(seed_dk, sd, SEED);
    pnp_keccak_wipe(&x);
    explicit_bzero(sd, sizeof sd);
}

/* PKE.Encrypt: ct = u || v (the first 14,405 bytes of a KEM ciphertext) */
static void pke_encrypt(struct ws *w, uint8_t *ct, const uint8_t ek[PNP_HQC_PK], const uint8_t m[K],
                        const uint8_t theta[SEED])
{
    struct pnp_keccak x;
    xof_init(&x, ek);
    sample_vect(&x, w->h);
    vec_load(w->s, WORDS, ek + SEED, NBYTES);
    xof_init(&x, theta);
    sample_fixed2(&x, w->r2, OMEGA_R); /* the specification's order: r2, e, r1 */
    sample_fixed2(&x, w->e, OMEGA_E);
    sample_fixed2(&x, w->r1, OMEGA_R);
    vec_mul(w->u2, w->h, w->r2, &w->mw);
    for (size_t i = 0; i < WORDS; i++)
        w->u2[i] ^= w->r1[i];
    vec_mul(w->t, w->s, w->r2, &w->mw);
    for (size_t i = 0; i < WORDS; i++)
        w->t[i] ^= w->e[i];
    vec_truncate(w->t);
    code_encode(w->cv, m);
    vec_load(w->v2, WORDS, w->cv, CBYTES);
    for (size_t i = 0; i < WORDS; i++)
        w->v2[i] ^= w->t[i];
    vec_store(ct, NBYTES, w->u2);
    vec_store(ct + NBYTES, CBYTES, w->v2);
    pnp_keccak_wipe(&x);
}

/* PKE.Decrypt of the ciphertext's u, v. Bits of u at or above n (an honest u has none) are dropped for the
 * multiplication only, which needs inputs below degree n; such a ciphertext never matches its re-encryption, so it
 * is rejected whatever m comes out. */
static void pke_decrypt(struct ws *w, uint8_t m[K], const uint8_t seed_dk[SEED], const uint8_t *ct)
{
    struct pnp_keccak x;
    xof_init(&x, seed_dk);
    sample_fixed1(&x, w->y, OMEGA);
    vec_load(w->u, WORDS, ct, NBYTES);
    w->u[WORDS - 1] &= ((uint64_t)1 << (N % 64)) - 1;
    vec_load(w->v, WORDS, ct + NBYTES, CBYTES);
    vec_mul(w->t, w->u, w->y, &w->mw);
    vec_truncate(w->t);
    for (size_t i = 0; i < WORDS; i++)
        w->v[i] ^= w->t[i];
    vec_store(w->cv, CBYTES, w->v);
    code_decode(m, w->cv);
    pnp_keccak_wipe(&x);
}

/* seed_PKE (and, for decapsulation, sigma) from seed_KEM: XOF(seed_KEM || 32) */
static void kem_seeds(uint8_t seed_pke[SEED], uint8_t sigma[K], const uint8_t sk[PNP_HQC_SK])
{
    struct pnp_keccak x;
    const uint8_t dom = K;
    xof_init(&x, sk);
    pnp_keccak_absorb(&x, &dom, 1);
    pnp_keccak_squeeze(&x, seed_pke, SEED);
    if (sigma)
        pnp_keccak_squeeze(&x, sigma, K);
    pnp_keccak_wipe(&x);
}

int pnp_hqc_pk_ok(const uint8_t pk[PNP_HQC_PK]) { return (pk[PNP_HQC_PK - 1] & 0xe0) == 0; }

int pnp_hqc_keygen(uint8_t pk[PNP_HQC_PK], uint8_t sk[PNP_HQC_SK], const uint8_t rnd[PNP_HQC_KEYGEN_RND])
{
    struct ws *w = ws_get();
    if (!w)
        return -1;
    uint8_t seed_pke[SEED], seed_dk[SEED];
    kem_seeds(seed_pke, NULL, rnd);
    pke_keygen(w, seed_dk, seed_pke);
    memcpy(pk, w->ek, PNP_HQC_PK);
    memcpy(sk, rnd, PNP_HQC_SK);
    explicit_bzero(seed_pke, sizeof seed_pke);
    explicit_bzero(seed_dk, sizeof seed_dk);
    ws_put(w);
    return 0;
}

int pnp_hqc_encaps(uint8_t ct[PNP_HQC_CT], uint8_t ss[PNP_HQC_SS], const uint8_t pk[PNP_HQC_PK],
                   const uint8_t rnd[PNP_HQC_ENCAPS_RND])
{
    if (!pnp_hqc_pk_ok(pk))
        return -1;
    struct ws *w = ws_get();
    if (!w)
        return -1;
    const uint8_t *m = rnd, *salt = rnd + K;
    uint8_t hek[32], kt[64];
    hash_dom(hek, 32, DOM_H, pk, PNP_HQC_PK, NULL, 0, NULL, 0, NULL, 0);
    hash_dom(kt, 64, DOM_G, hek, 32, m, K, salt, SALT, NULL, 0);
    pke_encrypt(w, ct, pk, m, kt + 32);
    memcpy(ct + NBYTES + CBYTES, salt, SALT);
    memcpy(ss, kt, PNP_HQC_SS);
    explicit_bzero(kt, sizeof kt);
    ws_put(w);
    return 0;
}

int pnp_hqc_decaps(uint8_t ss[PNP_HQC_SS], const uint8_t ct[PNP_HQC_CT], const uint8_t sk[PNP_HQC_SK])
{
    struct ws *w = ws_get();
    if (!w) {
        memset(ss, 0, PNP_HQC_SS);
        return -1;
    }
    const uint8_t *salt = ct + NBYTES + CBYTES;
    uint8_t seed_pke[SEED], sigma[K], seed_dk[SEED], m[K], hek[32], kt[64], kbar[32];
    kem_seeds(seed_pke, sigma, sk);
    pke_keygen(w, seed_dk, seed_pke);
    pke_decrypt(w, m, seed_dk, ct);
    hash_dom(hek, 32, DOM_H, w->ek, PNP_HQC_PK, NULL, 0, NULL, 0, NULL, 0);
    hash_dom(kt, 64, DOM_G, hek, 32, m, K, salt, SALT, NULL, 0);
    pke_encrypt(w, w->ct2, w->ek, m, kt + 32);
    memcpy(w->ct2 + NBYTES + CBYTES, salt, SALT);
    hash_dom(kbar, 32, DOM_J, hek, 32, sigma, K, ct, PNP_HQC_CT, NULL, 0);
    uint8_t diff = 0; /* every byte compared, whatever the first difference */
    for (size_t i = 0; i < PNP_HQC_CT; i++)
        diff |= ct[i] ^ w->ct2[i];
    uint8_t keep = (uint8_t)~nz8(diff); /* 0xff: the ciphertext is what re-encryption gives */
    for (int i = 0; i < PNP_HQC_SS; i++)
        ss[i] = (uint8_t)((kt[i] & keep) | (kbar[i] & ~keep));
    explicit_bzero(seed_pke, sizeof seed_pke);
    explicit_bzero(sigma, sizeof sigma);
    explicit_bzero(seed_dk, sizeof seed_dk);
    explicit_bzero(m, sizeof m);
    explicit_bzero(kt, sizeof kt);
    explicit_bzero(kbar, sizeof kbar);
    ws_put(w);
    return 0;
}

/* ---- Self-check (tests) */

int pnp_hqc_check_tables(void)
{
    /* X^8 + X^4 + X^3 + X + 1 is irreducible and alpha = 0x03 generates the whole multiplicative group: its powers
     * alpha^0 .. alpha^254 are 255 different nonzero bytes (a reducible modulus, or an alpha of smaller order,
     * would repeat one) */
    uint8_t e[255], seen[256] = {0};
    gf_powers(e);
    for (int i = 0; i < 255; i++) {
        if (!e[i] || seen[e[i]])
            return -1;
        seen[e[i]] = 1;
    }
    /* g(X) = (X + alpha)(X + alpha^2)...(X + alpha^2t), built up one factor at a time */
    uint8_t g[2 * T + 1] = {1};
    for (int i = 1; i <= 2 * T; i++) {
        for (int j = i; j > 0; j--)
            g[j] = (uint8_t)(g[j - 1] ^ gf_mul(g[j], e[i]));
        g[0] = gf_mul(g[0], e[i]);
    }
    return memcmp(g, RS_G, sizeof g) ? -1 : 0;
}
