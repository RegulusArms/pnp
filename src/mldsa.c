/* ML-DSA-87 (mldsa.h), written from FIPS 204: Algorithms 2-3 (pure ML-DSA with a context), 6-8 (the internal key
 * generation, signing and verification), 14-40 (encodings, sampling, rounding, hints) and 41-42 (the NTT). Numbers
 * mod q are kept in [0, q); products are reduced with % by the constant q, which compilers turn into
 * multiplications, not a division. Comparisons on secret values are written as masks. */
#define _GNU_SOURCE
#include "mldsa.h"

#include "keccak.h"

#include <string.h>

#define Q 8380417
#define D 13
#define TAU 60
#define CT 64 /* lambda / 4: the commitment hash c~ */
#define GAMMA1 (1 << 19)
#define GAMMA2 ((Q - 1) / 32)
#define K 8
#define LL 7 /* l */
#define ETA 2
#define BETA (TAU * ETA)
#define OMEGA 75
#define N 256

typedef struct {
    int32_t c[N]; /* each in [0, q) */
} poly;

static int32_t zetas[N]; /* zeta^BitRev8(k) mod q, zeta = 1753 (FIPS 204 7.5), computed once */
static int zetas_ready;

static int32_t mulq(int32_t a, int32_t b) { return (int32_t)(((uint64_t)(uint32_t)a * (uint32_t)b) % Q); }

/* -1 if v < 0, else 0: the sign as a mask, by an unsigned shift (shifting a negative int is not portable C) */
static int32_t neg(int32_t v) { return -(int32_t)((uint32_t)v >> 31); }

/* a + b and a - b mod q for a, b in [0, q), without a branch */
static int32_t addq(int32_t a, int32_t b)
{
    int32_t s = a + b - Q;
    return s + (Q & neg(s));
}
static int32_t subq(int32_t a, int32_t b)
{
    int32_t s = a - b;
    return s + (Q & neg(s));
}

/* x mod+- q for x in [0, q): the representative in [-(q-1)/2, (q-1)/2] */
static int32_t centered(int32_t x) { return x - (Q & neg((Q - 1) / 2 - x)); }

static int32_t absval(int32_t x) { return (x ^ neg(x)) - neg(x); }

/* an integer in (-q, q) to [0, q) */
static int32_t modq(int32_t x) { return x + (Q & neg(x)); }

static void init_zetas(void)
{
    if (zetas_ready)
        return;
    for (int k = 0; k < N; k++) {
        int r = 0;
        for (int b = 0; b < 8; b++) /* BitRev8 (Algorithm 43) */
            r |= (k >> b & 1) << (7 - b);
        int32_t z = 1;
        for (int e = 0; e < r; e++)
            z = mulq(z, 1753);
        zetas[k] = z;
    }
    zetas_ready = 1;
}

/* Algorithm 41 */
static void ntt(poly *w)
{
    int m = 0;
    for (int len = 128; len >= 1; len /= 2)
        for (int start = 0; start < N; start += 2 * len) {
            int32_t z = zetas[++m];
            for (int j = start; j < start + len; j++) {
                int32_t t = mulq(z, w->c[j + len]);
                w->c[j + len] = subq(w->c[j], t);
                w->c[j] = addq(w->c[j], t);
            }
        }
}

/* Algorithm 42 */
static void intt(poly *w)
{
    int m = N;
    for (int len = 1; len < N; len *= 2)
        for (int start = 0; start < N; start += 2 * len) {
            int32_t z = Q - zetas[--m];
            for (int j = start; j < start + len; j++) {
                int32_t t = w->c[j];
                w->c[j] = addq(t, w->c[j + len]);
                w->c[j + len] = mulq(z, subq(t, w->c[j + len]));
            }
        }
    for (int j = 0; j < N; j++)
        w->c[j] = mulq(8347681, w->c[j]); /* 256^-1 mod q */
}

static void pmul(poly *r, const poly *a, const poly *b) /* in the NTT domain (Algorithm 45) */
{
    for (int i = 0; i < N; i++)
        r->c[i] = mulq(a->c[i], b->c[i]);
}

/* ---- bits (IntegerToBits / BitsToBytes order: least significant bit first) ---- */

static void pack(uint8_t *out, const uint32_t *v, int bits)
{
    memset(out, 0, (size_t)(32 * bits));
    for (int i = 0; i < N; i++)
        for (int b = 0; b < bits; b++)
            out[(i * bits + b) / 8] |= (uint8_t)((v[i] >> b & 1) << ((i * bits + b) % 8));
}

static void unpack(uint32_t *v, const uint8_t *in, int bits)
{
    for (int i = 0; i < N; i++) {
        uint32_t x = 0;
        for (int b = 0; b < bits; b++)
            x |= (uint32_t)(in[(i * bits + b) / 8] >> ((i * bits + b) % 8) & 1) << b;
        v[i] = x;
    }
}

/* BitPack(w, a, b) (Algorithm 17): b - w_i in bitlen(a + b) bits; w in [-a, b], stored mod q */
static void bitpack(uint8_t *out, const poly *w, int32_t b, int bits)
{
    uint32_t v[N];
    for (int i = 0; i < N; i++)
        v[i] = (uint32_t)(b - centered(w->c[i]));
    pack(out, v, bits);
    explicit_bzero(v, sizeof v);
}

/* BitUnpack (Algorithm 19), result mod q */
static void bitunpack(poly *w, const uint8_t *in, int32_t b, int bits)
{
    uint32_t v[N];
    unpack(v, in, bits);
    for (int i = 0; i < N; i++)
        w->c[i] = modq(b - (int32_t)v[i]);
    explicit_bzero(v, sizeof v);
}

/* ---- sampling (7.3) ---- */

/* Algorithm 30, with G = SHAKE128 */
static void rej_ntt_poly(poly *a, const uint8_t rho[32], int s, int r)
{
    uint8_t seed[34], b[3];
    struct pnp_keccak x;
    memcpy(seed, rho, 32);
    seed[32] = (uint8_t)s;
    seed[33] = (uint8_t)r;
    pnp_shake128_init(&x);
    pnp_keccak_absorb(&x, seed, 34);
    for (int j = 0; j < N;) {
        pnp_keccak_squeeze(&x, b, 3);
        int32_t z = (int32_t)((uint32_t)(b[2] & 0x7f) << 16 | (uint32_t)b[1] << 8 | b[0]); /* Algorithm 14 */
        if (z < Q) /* rejection on public data */
            a->c[j++] = z;
    }
}

/* Algorithm 32 */
static void expand_a(poly A[K][LL], const uint8_t rho[32])
{
    for (int r = 0; r < K; r++)
        for (int s = 0; s < LL; s++)
            rej_ntt_poly(&A[r][s], rho, s, r);
}

/* Algorithm 31 for eta = 2, with Algorithm 15; seed rho' || IntegerToBytes(r, 2) */
static void rej_bounded_poly(poly *a, const uint8_t rho[64], int r)
{
    uint8_t seed[66], z;
    struct pnp_keccak x;
    memcpy(seed, rho, 64);
    seed[64] = (uint8_t)r;
    seed[65] = (uint8_t)(r >> 8);
    pnp_shake256_init(&x);
    pnp_keccak_absorb(&x, seed, 66);
    for (int j = 0; j < N;) {
        pnp_keccak_squeeze(&x, &z, 1);
        int z0 = z & 15, z1 = z >> 4;
        if (z0 < 15)
            a->c[j++] = modq(2 - z0 % 5);
        if (z1 < 15 && j < N)
            a->c[j++] = modq(2 - z1 % 5);
    }
    pnp_keccak_wipe(&x);
    explicit_bzero(seed, sizeof seed);
    z = 0;
}

/* Algorithm 34: y[r] from H(rho'' || IntegerToBytes(mu + r, 2), 32 c), c = 20 */
static void expand_mask(poly y[LL], const uint8_t rho[64], int mu)
{
    uint8_t seed[66], v[32 * 20];
    memcpy(seed, rho, 64);
    for (int r = 0; r < LL; r++) {
        seed[64] = (uint8_t)(mu + r);
        seed[65] = (uint8_t)((mu + r) >> 8);
        pnp_shake256(v, sizeof v, seed, sizeof seed);
        bitunpack(&y[r], v, GAMMA1, 20);
    }
    explicit_bzero(seed, sizeof seed);
    explicit_bzero(v, sizeof v);
}

/* Algorithm 29 */
static void sample_in_ball(poly *c, const uint8_t ct[CT])
{
    uint8_t s[8], j;
    struct pnp_keccak x;
    memset(c, 0, sizeof *c);
    pnp_shake256_init(&x);
    pnp_keccak_absorb(&x, ct, CT);
    pnp_keccak_squeeze(&x, s, 8);
    for (int i = N - TAU; i < N; i++) {
        do
            pnp_keccak_squeeze(&x, &j, 1);
        while (j > i);
        c->c[i] = c->c[j];
        int h = s[(i + TAU - N) / 8] >> ((i + TAU - N) % 8) & 1;
        c->c[j] = h ? Q - 1 : 1;
    }
}

/* ---- rounding (7.4), on r in [0, q) ---- */

static void power2round(int32_t r, int32_t *r1, int32_t *r0)
{
    int32_t x = r & ((1 << D) - 1);
    x -= (1 << D) & neg((1 << (D - 1)) - x); /* mod+- 2^d: into (-2^12, 2^12] */
    *r0 = x;
    *r1 = (r - x) >> D;
}

/* Algorithm 36 */
static void decompose(int32_t r, int32_t *r1, int32_t *r0)
{
    int32_t x = r % (2 * GAMMA2);
    x -= (2 * GAMMA2) & neg(GAMMA2 - x); /* mod+- 2 gamma2 */
    int32_t d = r - x - (Q - 1);
    int32_t top = ~neg(d | -d); /* all ones when r - r0 = q - 1 */
    *r1 = ((r - x) / (2 * GAMMA2)) & ~top;
    *r0 = x - (1 & top);
}

static int32_t highbits(int32_t r)
{
    int32_t r1, r0;
    decompose(r, &r1, &r0);
    return r1;
}

static int32_t lowbits(int32_t r)
{
    int32_t r1, r0;
    decompose(r, &r1, &r0);
    return r0;
}

/* Algorithm 40 (verification: public data) */
static int32_t use_hint(int h, int32_t r)
{
    int32_t r1, r0;
    decompose(r, &r1, &r0);
    if (h && r0 > 0)
        return (r1 + 1) & 15;
    if (h)
        return (r1 - 1) & 15; /* m = (q - 1) / (2 gamma2) = 16 */
    return r1;
}

/* w1Encode (Algorithm 28): 4 bits a coefficient */
static void w1_encode(uint8_t out[K * 128], const poly w1[K])
{
    uint32_t v[N];
    for (int i = 0; i < K; i++) {
        for (int j = 0; j < N; j++)
            v[j] = (uint32_t)w1[i].c[j];
        pack(out + 128 * i, v, 4);
    }
}

/* ---- keys ---- */

struct keys {
    uint8_t rho[32], key[32], tr[64];
    poly s1[LL], s2[K], t0[K], t1[K];
};

/* Algorithm 6, keeping the parts instead of encoding sk (pnp stores xi only) */
static void keygen(struct keys *k, uint8_t pk[PNP_MLDSA_PK], const uint8_t xi[PNP_MLDSA_SEED])
{
    static poly A[K][LL]; /* public, large: kept off the stack */
    uint8_t in[34], h[128], rhop[64];
    poly s1h[LL], t;
    init_zetas();
    memcpy(in, xi, 32);
    in[32] = K;
    in[33] = LL;
    pnp_shake256(h, 128, in, sizeof in);
    memcpy(k->rho, h, 32);
    memcpy(rhop, h + 32, 64);
    memcpy(k->key, h + 96, 32);
    expand_a(A, k->rho);
    for (int r = 0; r < LL; r++)
        rej_bounded_poly(&k->s1[r], rhop, r);
    for (int r = 0; r < K; r++)
        rej_bounded_poly(&k->s2[r], rhop, r + LL);
    for (int r = 0; r < LL; r++) {
        s1h[r] = k->s1[r];
        ntt(&s1h[r]);
    }
    memcpy(pk, k->rho, 32);
    for (int i = 0; i < K; i++) {
        poly acc = {{0}};
        for (int j = 0; j < LL; j++) {
            pmul(&t, &A[i][j], &s1h[j]);
            for (int n = 0; n < N; n++)
                acc.c[n] = addq(acc.c[n], t.c[n]);
        }
        intt(&acc);
        uint32_t v[N];
        for (int n = 0; n < N; n++) {
            int32_t r1, r0;
            power2round(addq(acc.c[n], k->s2[i].c[n]), &r1, &r0);
            k->t1[i].c[n] = r1;
            k->t0[i].c[n] = modq(r0);
            v[n] = (uint32_t)r1;
        }
        pack(pk + 32 + 320 * i, v, 10); /* pkEncode (Algorithm 22): bitlen(q-1) - d = 10 */
    }
    pnp_shake256(k->tr, 64, pk, PNP_MLDSA_PK);
    explicit_bzero(in, sizeof in);
    explicit_bzero(h, sizeof h);
    explicit_bzero(rhop, sizeof rhop);
    explicit_bzero(s1h, sizeof s1h);
    explicit_bzero(&t, sizeof t);
}

/* What the wipes in these functions can't reach: values the compiler keeps in registers and spills to the stack.
 * Making a public key and signing each run in a function of their own (noinline), about 45 and 125 KiB deep; their
 * public entry points then call this, which zeroes 160 KiB from just below them (tests/test_pq.c compares the stack
 * after signatures with two keys). */
static __attribute__((noinline)) void scrub_stack(void)
{
    uint8_t z[160 << 10];
    explicit_bzero(z, sizeof z);
    __asm__ __volatile__("" : : "r"(z) : "memory"); /* z is used: the wipe is kept */
}

static __attribute__((noinline)) void m_pub(uint8_t pk[PNP_MLDSA_PK], const uint8_t xi[PNP_MLDSA_SEED])
{
    struct keys k;
    keygen(&k, pk, xi);
    explicit_bzero(&k, sizeof k);
}

void pnp_mldsa_pub(uint8_t pk[PNP_MLDSA_PK], const uint8_t xi[PNP_MLDSA_SEED])
{
    m_pub(pk, xi);
    scrub_stack();
}

/* mu = H(tr || M', 64), M' = 0 || |ctx| || ctx || M (Algorithm 2 line 10, Algorithm 7 line 6) */
static void message_rep(uint8_t mu[64], const uint8_t tr[64], const uint8_t *ctx, size_t ctxlen, const void *m,
                        size_t mlen)
{
    uint8_t pre[2] = {0, (uint8_t)ctxlen};
    struct pnp_keccak x;
    pnp_shake256_init(&x);
    pnp_keccak_absorb(&x, tr, 64);
    pnp_keccak_absorb(&x, pre, 2);
    pnp_keccak_absorb(&x, ctx, ctxlen);
    pnp_keccak_absorb(&x, m, mlen);
    pnp_keccak_squeeze(&x, mu, 64);
}

static int32_t inf_norm(const poly *p) /* ||p||_inf of the centered representatives */
{
    int32_t mx = 0;
    for (int i = 0; i < N; i++) {
        int32_t a = absval(centered(p->c[i]));
        mx ^= (mx ^ a) & neg(mx - a); /* max without a branch */
    }
    return mx;
}

static __attribute__((noinline)) int m_sign(uint8_t sig[PNP_MLDSA_SIG], const uint8_t xi[PNP_MLDSA_SEED],
                                            const uint8_t *ctx, size_t ctxlen, const void *m, size_t mlen,
                                            const uint8_t rnd[PNP_MLDSA_RND])
{
    /* secrets on the stack (inside pnp's locked stack window), wiped before returning; A and pk are public */
    static poly A[K][LL];
    static uint8_t pk[PNP_MLDSA_PK];
    struct keys k;
    poly s1h[LL], s2h[K], t0h[K], y[LL], w[K], w1[K], z[LL], cs2[K], ct0[K], tmp;
    uint8_t mu[64], rpp[64], in[128], w1e[K * 128], ct[CT], hb[K][N];
    if (ctxlen > 255)
        return -1;
    keygen(&k, pk, xi);
    expand_a(A, k.rho);
    for (int i = 0; i < LL; i++) {
        s1h[i] = k.s1[i];
        ntt(&s1h[i]);
    }
    for (int i = 0; i < K; i++) {
        s2h[i] = k.s2[i];
        ntt(&s2h[i]);
        t0h[i] = k.t0[i];
        ntt(&t0h[i]);
    }
    message_rep(mu, k.tr, ctx, ctxlen, m, mlen);
    memcpy(in, k.key, 32); /* rho'' = H(K || rnd || mu, 64) */
    memcpy(in + 32, rnd, 32);
    memcpy(in + 64, mu, 64);
    pnp_shake256(rpp, 64, in, 128);
    for (int kappa = 0;; kappa += LL) {
        expand_mask(y, rpp, kappa);
        for (int i = 0; i < LL; i++) {
            z[i] = y[i];
            ntt(&z[i]); /* z holds NTT(y) for now */
        }
        for (int i = 0; i < K; i++) {
            memset(&w[i], 0, sizeof w[i]);
            for (int j = 0; j < LL; j++) {
                pmul(&tmp, &A[i][j], &z[j]);
                for (int n = 0; n < N; n++)
                    w[i].c[n] = addq(w[i].c[n], tmp.c[n]);
            }
            intt(&w[i]);
            for (int n = 0; n < N; n++)
                w1[i].c[n] = highbits(w[i].c[n]);
        }
        w1_encode(w1e, w1);
        struct pnp_keccak x;
        pnp_shake256_init(&x);
        pnp_keccak_absorb(&x, mu, 64);
        pnp_keccak_absorb(&x, w1e, sizeof w1e);
        pnp_keccak_squeeze(&x, ct, CT);
        poly c, ch;
        sample_in_ball(&c, ct);
        ch = c;
        ntt(&ch);
        int ok = 1;
        for (int i = 0; i < LL; i++) { /* z = y + c s1 */
            pmul(&tmp, &ch, &s1h[i]);
            intt(&tmp);
            for (int n = 0; n < N; n++)
                z[i].c[n] = addq(y[i].c[n], tmp.c[n]);
            ok &= inf_norm(&z[i]) < GAMMA1 - BETA;
        }
        for (int i = 0; i < K; i++) { /* r0 = LowBits(w - c s2) */
            pmul(&cs2[i], &ch, &s2h[i]);
            intt(&cs2[i]);
            for (int n = 0; n < N; n++) {
                int32_t r0 = lowbits(subq(w[i].c[n], cs2[i].c[n]));
                ok &= absval(r0) < GAMMA2 - BETA;
            }
        }
        if (!ok) /* rejection: how many tries it took is public by design */
            continue;
        int ones = 0;
        for (int i = 0; i < K; i++) {
            pmul(&ct0[i], &ch, &t0h[i]);
            intt(&ct0[i]);
            ok &= inf_norm(&ct0[i]) < GAMMA2;
            for (int n = 0; n < N; n++) {
                /* MakeHint(-ct0, w - cs2 + ct0): HighBits(w - cs2 + ct0) != HighBits(w - cs2), as a 0 or 1 */
                int32_t r = subq(w[i].c[n], cs2[i].c[n]);
                int32_t d = highbits(addq(r, ct0[i].c[n])) ^ highbits(r);
                hb[i][n] = (uint8_t)((uint32_t)(d | -d) >> 31);
                ones += hb[i][n];
            }
        }
        if (!ok || ones > OMEGA)
            continue;
        memcpy(sig, ct, CT); /* sigEncode (Algorithm 26): this attempt is accepted and becomes public */
        for (int i = 0; i < LL; i++)
            bitpack(sig + CT + 640 * i, &z[i], GAMMA1, 20);
        uint8_t *hint = sig + CT + LL * 640; /* HintBitPack (Algorithm 20) */
        memset(hint, 0, OMEGA + K);
        int idx = 0;
        for (int i = 0; i < K; i++) {
            for (int n = 0; n < N; n++)
                if (hb[i][n])
                    hint[idx++] = (uint8_t)n;
            hint[OMEGA + i] = (uint8_t)idx;
        }
        break;
    }
    explicit_bzero(&k, sizeof k);
    explicit_bzero(s1h, sizeof s1h);
    explicit_bzero(s2h, sizeof s2h);
    explicit_bzero(t0h, sizeof t0h);
    explicit_bzero(y, sizeof y);
    explicit_bzero(w, sizeof w);
    explicit_bzero(z, sizeof z);
    explicit_bzero(cs2, sizeof cs2);
    explicit_bzero(ct0, sizeof ct0);
    explicit_bzero(&tmp, sizeof tmp);
    explicit_bzero(rpp, sizeof rpp);
    explicit_bzero(in, sizeof in);
    explicit_bzero(hb, sizeof hb);
    explicit_bzero(w1, sizeof w1);
    explicit_bzero(w1e, sizeof w1e);
    return 0;
}

int pnp_mldsa_sign(uint8_t sig[PNP_MLDSA_SIG], const uint8_t xi[PNP_MLDSA_SEED], const uint8_t *ctx, size_t ctxlen,
                   const void *m, size_t mlen, const uint8_t rnd[PNP_MLDSA_RND])
{
    int r = m_sign(sig, xi, ctx, ctxlen, m, mlen, rnd);
    scrub_stack();
    return r;
}

int pnp_mldsa_verify(const uint8_t sig[PNP_MLDSA_SIG], const uint8_t pk[PNP_MLDSA_PK], const uint8_t *ctx,
                     size_t ctxlen, const void *m, size_t mlen)
{
    static poly A[K][LL], z[LL], t1[K], w[K], tmp;
    static uint8_t h[K][N], w1e[K * 128];
    uint8_t tr[64], mu[64], ct[CT];
    uint32_t v[N];
    if (ctxlen > 255)
        return -1;
    init_zetas();
    /* sigDecode (Algorithm 27) with HintBitUnpack (Algorithm 21) */
    const uint8_t *y = sig + CT + LL * 640;
    memset(h, 0, sizeof h);
    int idx = 0;
    for (int i = 0; i < K; i++) {
        if (y[OMEGA + i] < idx || y[OMEGA + i] > OMEGA)
            return -1;
        int first = idx;
        while (idx < y[OMEGA + i]) {
            if (idx > first && y[idx - 1] >= y[idx])
                return -1;
            h[i][y[idx]] = 1;
            idx++;
        }
    }
    for (int i = idx; i < OMEGA; i++)
        if (y[i] != 0)
            return -1;
    for (int i = 0; i < LL; i++) {
        bitunpack(&z[i], sig + CT + 640 * i, GAMMA1, 20);
        if (inf_norm(&z[i]) >= GAMMA1 - BETA)
            return -1;
    }
    for (int i = 0; i < K; i++) { /* pkDecode (Algorithm 23) */
        unpack(v, pk + 32 + 320 * i, 10);
        for (int n = 0; n < N; n++)
            t1[i].c[n] = (int32_t)(v[n] << D); /* t1 2^d < q */
        ntt(&t1[i]);
    }
    expand_a(A, pk);
    pnp_shake256(tr, 64, pk, PNP_MLDSA_PK);
    message_rep(mu, tr, ctx, ctxlen, m, mlen);
    poly c;
    sample_in_ball(&c, sig);
    ntt(&c);
    for (int i = 0; i < LL; i++)
        ntt(&z[i]);
    for (int i = 0; i < K; i++) { /* w'_approx = A z - c t1 2^d */
        memset(&w[i], 0, sizeof w[i]);
        for (int j = 0; j < LL; j++) {
            pmul(&tmp, &A[i][j], &z[j]);
            for (int n = 0; n < N; n++)
                w[i].c[n] = addq(w[i].c[n], tmp.c[n]);
        }
        pmul(&tmp, &c, &t1[i]);
        for (int n = 0; n < N; n++)
            w[i].c[n] = subq(w[i].c[n], tmp.c[n]);
        intt(&w[i]);
        for (int n = 0; n < N; n++)
            w[i].c[n] = use_hint(h[i][n], w[i].c[n]);
    }
    w1_encode(w1e, w);
    struct pnp_keccak x;
    pnp_shake256_init(&x);
    pnp_keccak_absorb(&x, mu, 64);
    pnp_keccak_absorb(&x, w1e, sizeof w1e);
    pnp_keccak_squeeze(&x, ct, CT);
    return memcmp(ct, sig, CT) == 0 ? 0 : -1;
}
