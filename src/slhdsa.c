/* SLH-DSA-SHAKE-256s (FIPS 205). Written to follow the standard's algorithms one for one (their numbers are in the
 * comments), not for speed: the tree nodes are recomputed from the seeds each time rather than cached. Parameters
 * (FIPS 205 Table 2, SLH-DSA-SHAKE-256s): n = 32, h = 64, d = 8, h' = 8, a = 14, k = 22, lg w = 4, m = 47.
 *
 * Every hash is SHAKE256 (FIPS 205 section 11.1):
 *   H_msg(R, PK.seed, PK.root, M) = SHAKE256(R || PK.seed || PK.root || M, 8m)
 *   PRF(PK.seed, SK.seed, ADRS)   = SHAKE256(PK.seed || ADRS || SK.seed, 8n)
 *   PRF_msg(SK.prf, opt_rand, M)  = SHAKE256(SK.prf || opt_rand || M, 8n)
 *   F, H, T_l(PK.seed, ADRS, M)   = SHAKE256(PK.seed || ADRS || M, 8n)
 *
 * Secrets (SK.seed, SK.prf) only ever go into SHAKE; the indices that steer the computation come from the message
 * digest, which is public. So no branch or memory access depends on a secret. */
#define _GNU_SOURCE
#include "slhdsa.h"

#include "keccak.h"

#include <string.h>

#define N PNP_SLH_N
#define H_FULL 64
#define D 8
#define HP 8 /* h' = h / d, the height of each XMSS tree */
#define A 14
#define K 22
#define LGW 4
#define W 16
#define LEN1 64 /* 8n / lg w */
#define LEN2 3  /* floor(log2(len1 (w - 1)) / lg w) + 1 */
#define LEN (LEN1 + LEN2)
#define M_BYTES 47
#define MD_BYTES 39       /* ceil(k a / 8) */
#define TREE_BYTES 7      /* ceil((h - h / d) / 8) */
#define LEAF_BYTES 1      /* ceil(h / 8d) */
#define FORS_SIG (K * (A + 1) * N)
#define XMSS_SIG ((LEN + HP) * N)

/* ADRS (FIPS 205 section 4.2): layer (bytes 0-3), tree (4-15), type (16-19), then three words whose meaning
 * depends on the type: key pair (20-23), chain or tree height (24-27), hash or tree index (28-31). Big-endian. */
enum { WOTS_HASH = 0, WOTS_PK = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4, WOTS_PRF = 5, FORS_PRF = 6 };

typedef struct {
    uint8_t b[32];
} adrs;

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void set_layer(adrs *a, uint32_t l) { put32(a->b, l); }
static void set_tree(adrs *a, uint64_t t)
{
    memset(a->b + 4, 0, 4); /* h - h/d = 56 bits fit in the low 8 of the 12 bytes */
    put32(a->b + 8, (uint32_t)(t >> 32));
    put32(a->b + 12, (uint32_t)t);
}
static void set_type_clear(adrs *a, uint32_t t) /* setTypeAndClear */
{
    put32(a->b + 16, t);
    memset(a->b + 20, 0, 12);
}
static void set_keypair(adrs *a, uint32_t i) { put32(a->b + 20, i); }
static uint32_t get_keypair(const adrs *a) { return get32(a->b + 20); }
static void set_chain(adrs *a, uint32_t i) { put32(a->b + 24, i); }
static void set_height(adrs *a, uint32_t z) { put32(a->b + 24, z); }
static void set_hash(adrs *a, uint32_t i) { put32(a->b + 28, i); }
static void set_index(adrs *a, uint32_t i) { put32(a->b + 28, i); }
static uint32_t get_index(const adrs *a) { return get32(a->b + 28); }

struct keys {
    const uint8_t *pk_seed, *sk_seed; /* sk_seed is NULL when verifying */
};

/* F, H and T_l: SHAKE256(PK.seed || ADRS || in) */
static void thash(uint8_t out[N], const struct keys *ks, const adrs *a, const uint8_t *in, size_t inlen)
{
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, ks->pk_seed, N);
    pnp_keccak_absorb(&s, a->b, 32);
    pnp_keccak_absorb(&s, in, inlen);
    pnp_keccak_squeeze(&s, out, N);
    pnp_keccak_wipe(&s);
}

/* PRF: SHAKE256(PK.seed || ADRS || SK.seed) */
static void prf(uint8_t out[N], const struct keys *ks, const adrs *a)
{
    thash(out, ks, a, ks->sk_seed, N);
}

/* Algorithm 4, base_2b: X read as a big-endian bit string, cut into out_len numbers of b bits */
static void base_2b(uint32_t *out, const uint8_t *x, unsigned b, size_t out_len)
{
    size_t in = 0;
    unsigned bits = 0;
    uint32_t total = 0;
    for (size_t i = 0; i < out_len; i++) {
        while (bits < b) {
            total = (total << 8) | x[in++];
            bits += 8;
        }
        bits -= b;
        out[i] = (total >> bits) & ((1u << b) - 1);
    }
}

/* Algorithm 5, chain: s steps of F from step i */
static void chain(uint8_t out[N], const uint8_t x[N], uint32_t i, uint32_t s, const struct keys *ks, adrs *a)
{
    memmove(out, x, N);
    for (uint32_t j = i; j < i + s; j++) {
        set_hash(a, j);
        thash(out, ks, a, out, N);
    }
}

/* The WOTS+ secret for chain i of the key pair a names (part of algorithms 6 and 7) */
static void wots_sk(uint8_t out[N], const struct keys *ks, const adrs *a, uint32_t i)
{
    adrs sk = *a;
    set_type_clear(&sk, WOTS_PRF);
    set_keypair(&sk, get_keypair(a));
    set_chain(&sk, i);
    prf(out, ks, &sk);
}

/* T_len over the chain ends: the WOTS+ public key */
static void wots_compress(uint8_t out[N], const struct keys *ks, const adrs *a, const uint8_t ends[LEN * N])
{
    adrs pk = *a;
    set_type_clear(&pk, WOTS_PK);
    set_keypair(&pk, get_keypair(a));
    thash(out, ks, &pk, ends, LEN * N);
}

/* Algorithm 6, wots_pkGen */
static void wots_pkgen(uint8_t out[N], const struct keys *ks, adrs *a)
{
    uint8_t ends[LEN * N], sk[N];
    for (uint32_t i = 0; i < LEN; i++) {
        wots_sk(sk, ks, a, i);
        set_chain(a, i);
        chain(ends + i * N, sk, 0, W - 1, ks, a);
    }
    wots_compress(out, ks, a, ends);
    explicit_bzero(sk, sizeof sk);
}

/* The base-w digits of a WOTS+ message: len1 digits, then the checksum's len2 (algorithms 7 and 8) */
static void wots_digits(uint32_t msg[LEN], const uint8_t m[N])
{
    base_2b(msg, m, LGW, LEN1);
    uint32_t csum = 0;
    for (int i = 0; i < LEN1; i++)
        csum += W - 1 - msg[i];
    csum <<= (8 - ((LEN2 * LGW) % 8)) % 8; /* 4: the checksum's 12 bits left-aligned in 2 bytes */
    uint8_t cb[2] = {(uint8_t)(csum >> 8), (uint8_t)csum};
    base_2b(msg + LEN1, cb, LGW, LEN2);
}

/* Algorithm 7, wots_sign */
static void wots_sign(uint8_t sig[LEN * N], const uint8_t m[N], const struct keys *ks, adrs *a)
{
    uint32_t msg[LEN] = {0}; /* filled by wots_digits; zeroed for the analyzer */
    uint8_t sk[N];
    wots_digits(msg, m);
    for (uint32_t i = 0; i < LEN; i++) {
        wots_sk(sk, ks, a, i);
        set_chain(a, i);
        chain(sig + i * N, sk, 0, msg[i], ks, a);
    }
    explicit_bzero(sk, sizeof sk);
}

/* Algorithm 8, wots_pkFromSig */
static void wots_pk_from_sig(uint8_t out[N], const uint8_t sig[LEN * N], const uint8_t m[N], const struct keys *ks,
                             adrs *a)
{
    uint32_t msg[LEN] = {0}; /* filled by wots_digits; zeroed for the analyzer */
    uint8_t ends[LEN * N];
    wots_digits(msg, m);
    for (uint32_t i = 0; i < LEN; i++) {
        set_chain(a, i);
        chain(ends + i * N, sig + i * N, msg[i], W - 1 - msg[i], ks, a);
    }
    wots_compress(out, ks, a, ends);
}

/* Algorithm 9, xmss_node: the node at height z, index i of the XMSS tree a names */
static void xmss_node(uint8_t out[N], const struct keys *ks, uint32_t i, uint32_t z, adrs *a)
{
    if (z == 0) {
        set_type_clear(a, WOTS_HASH);
        set_keypair(a, i);
        wots_pkgen(out, ks, a);
        return;
    }
    uint8_t lr[2 * N];
    xmss_node(lr, ks, 2 * i, z - 1, a);
    xmss_node(lr + N, ks, 2 * i + 1, z - 1, a);
    set_type_clear(a, TREE);
    set_height(a, z);
    set_index(a, i);
    thash(out, ks, a, lr, 2 * N);
}

/* Algorithm 10, xmss_sign: WOTS+ signature, then the authentication path */
static void xmss_sign(uint8_t sig[XMSS_SIG], const uint8_t m[N], const struct keys *ks, uint32_t idx, adrs *a)
{
    for (uint32_t j = 0; j < HP; j++)
        xmss_node(sig + (LEN + j) * N, ks, (idx >> j) ^ 1, j, a);
    set_type_clear(a, WOTS_HASH);
    set_keypair(a, idx);
    wots_sign(sig, m, ks, a);
}

/* Climbs from node0 (index idx at height 0 of a tree) to the root along an authentication path: the shared step
 * of algorithms 11 (XMSS) and 17 (FORS). idx is the leaf's index within its own tree; a's tree index may be
 * offset (the k FORS trees share one index space), which only matters to the division, not the parity. */
static void climb(uint8_t node[N], const struct keys *ks, adrs *a, uint32_t idx, const uint8_t *auth,
                  unsigned height)
{
    uint8_t buf[2 * N];
    for (unsigned k = 0; k < height; k++) {
        set_height(a, k + 1);
        if (((idx >> k) & 1) == 0) {
            set_index(a, get_index(a) / 2);
            memcpy(buf, node, N);
            memcpy(buf + N, auth + k * N, N);
        } else {
            set_index(a, (get_index(a) - 1) / 2);
            memcpy(buf, auth + k * N, N);
            memcpy(buf + N, node, N);
        }
        thash(node, ks, a, buf, 2 * N);
    }
}

/* Algorithm 11, xmss_pkFromSig */
static void xmss_pk_from_sig(uint8_t out[N], uint32_t idx, const uint8_t sig[XMSS_SIG], const uint8_t m[N],
                             const struct keys *ks, adrs *a)
{
    set_type_clear(a, WOTS_HASH);
    set_keypair(a, idx);
    wots_pk_from_sig(out, sig, m, ks, a);
    set_type_clear(a, TREE);
    set_index(a, idx);
    climb(out, ks, a, idx, sig + LEN * N, HP);
}

/* Algorithm 12, ht_sign */
static void ht_sign(uint8_t sig[D * XMSS_SIG], const uint8_t m[N], const struct keys *ks, uint64_t idx_tree,
                    uint32_t idx_leaf)
{
    adrs a;
    uint8_t root[N];
    memset(&a, 0, sizeof a);
    set_tree(&a, idx_tree);
    xmss_sign(sig, m, ks, idx_leaf, &a);
    xmss_pk_from_sig(root, idx_leaf, sig, m, ks, &a);
    for (uint32_t j = 1; j < D; j++) {
        idx_leaf = (uint32_t)(idx_tree & ((1u << HP) - 1));
        idx_tree >>= HP;
        set_layer(&a, j);
        set_tree(&a, idx_tree);
        xmss_sign(sig + j * XMSS_SIG, root, ks, idx_leaf, &a);
        if (j < D - 1)
            xmss_pk_from_sig(root, idx_leaf, sig + j * XMSS_SIG, root, ks, &a);
    }
}

/* Algorithm 13, ht_verify */
static int ht_verify(const uint8_t m[N], const uint8_t sig[D * XMSS_SIG], const struct keys *ks, uint64_t idx_tree,
                     uint32_t idx_leaf, const uint8_t pk_root[N])
{
    adrs a;
    uint8_t node[N];
    memset(&a, 0, sizeof a);
    set_tree(&a, idx_tree);
    xmss_pk_from_sig(node, idx_leaf, sig, m, ks, &a);
    for (uint32_t j = 1; j < D; j++) {
        idx_leaf = (uint32_t)(idx_tree & ((1u << HP) - 1));
        idx_tree >>= HP;
        set_layer(&a, j);
        set_tree(&a, idx_tree);
        xmss_pk_from_sig(node, idx_leaf, sig + j * XMSS_SIG, node, ks, &a);
    }
    return memcmp(node, pk_root, N) == 0; /* public values: no need for constant time */
}

/* Algorithm 14, fors_skGen */
static void fors_sk(uint8_t out[N], const struct keys *ks, const adrs *a, uint32_t idx)
{
    adrs sk = *a;
    set_type_clear(&sk, FORS_PRF);
    set_keypair(&sk, get_keypair(a));
    set_index(&sk, idx);
    prf(out, ks, &sk);
}

/* Algorithm 15, fors_node */
static void fors_node(uint8_t out[N], const struct keys *ks, uint32_t i, uint32_t z, adrs *a)
{
    if (z == 0) {
        uint8_t sk[N];
        fors_sk(sk, ks, a, i);
        set_height(a, 0);
        set_index(a, i);
        thash(out, ks, a, sk, N);
        explicit_bzero(sk, sizeof sk);
        return;
    }
    uint8_t lr[2 * N];
    fors_node(lr, ks, 2 * i, z - 1, a);
    fors_node(lr + N, ks, 2 * i + 1, z - 1, a);
    set_height(a, z);
    set_index(a, i);
    thash(out, ks, a, lr, 2 * N);
}

/* Algorithm 16, fors_sign: for each of the k trees, the revealed leaf secret and its authentication path */
static void fors_sign(uint8_t sig[FORS_SIG], const uint8_t md[MD_BYTES], const struct keys *ks, adrs *a)
{
    uint32_t idx[K] = {0}; /* base_2b fills it; zeroed first so the analyzer can see no read is uninitialised */
    base_2b(idx, md, A, K);
    for (uint32_t i = 0; i < K; i++) {
        uint8_t *p = sig + i * (A + 1) * N;
        fors_sk(p, ks, a, (i << A) + idx[i]);
        for (uint32_t j = 0; j < A; j++)
            fors_node(p + (1 + j) * N, ks, (i << (A - j)) + ((idx[i] >> j) ^ 1), j, a);
    }
}

/* Algorithm 17, fors_pkFromSig */
static void fors_pk_from_sig(uint8_t out[N], const uint8_t sig[FORS_SIG], const uint8_t md[MD_BYTES],
                             const struct keys *ks, adrs *a)
{
    uint32_t idx[K] = {0}; /* base_2b fills it; zeroed first so the analyzer can see no read is uninitialised */
    uint8_t roots[K * N];
    base_2b(idx, md, A, K);
    for (uint32_t i = 0; i < K; i++) {
        const uint8_t *p = sig + i * (A + 1) * N;
        uint8_t *node = roots + i * N;
        set_height(a, 0);
        set_index(a, (i << A) + idx[i]);
        thash(node, ks, a, p, N);
        climb(node, ks, a, idx[i], p + N, A);
    }
    adrs pk = *a;
    set_type_clear(&pk, FORS_ROOTS);
    set_keypair(&pk, get_keypair(a));
    thash(out, ks, &pk, roots, K * N);
}

void pnp_slh_keygen(uint8_t pk[PNP_SLH_PK], uint8_t sk[PNP_SLH_SK], const uint8_t seeds[3 * N])
{
    /* Algorithm 18, slh_keygen_internal: PK.root is the top XMSS tree's root */
    memmove(sk, seeds, 3 * N);
    struct keys ks = {sk + 2 * N, sk};
    adrs a;
    memset(&a, 0, sizeof a);
    set_layer(&a, D - 1);
    xmss_node(sk + 3 * N, &ks, 0, HP, &a);
    memcpy(pk, sk + 2 * N, 2 * N);
}

/* M' = 0 || |ctx| || ctx || M (FIPS 205 algorithms 22 and 24, pure SLH-DSA), absorbed without copying M */
static void absorb_mprime(struct pnp_keccak *s, const uint8_t *ctx, size_t ctxlen, const uint8_t *m, size_t mlen)
{
    uint8_t pre[2] = {0, (uint8_t)ctxlen};
    pnp_keccak_absorb(s, pre, 2);
    pnp_keccak_absorb(s, ctx, ctxlen);
    pnp_keccak_absorb(s, m, mlen);
}

/* H_msg, then the split of its 47 bytes into md, idx_tree and idx_leaf (algorithms 19 and 20) */
static void digest(uint8_t md[MD_BYTES], uint64_t *idx_tree, uint32_t *idx_leaf, const uint8_t r[N],
                   const uint8_t pk[PNP_SLH_PK], const uint8_t *ctx, size_t ctxlen, const uint8_t *m, size_t mlen)
{
    struct pnp_keccak s;
    uint8_t d[M_BYTES];
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, r, N);
    pnp_keccak_absorb(&s, pk, 2 * N);
    absorb_mprime(&s, ctx, ctxlen, m, mlen);
    pnp_keccak_squeeze(&s, d, M_BYTES);
    pnp_keccak_wipe(&s);
    memcpy(md, d, MD_BYTES);
    uint64_t t = 0;
    for (int i = 0; i < TREE_BYTES; i++)
        t = t << 8 | d[MD_BYTES + i];
    *idx_tree = t & ((1ULL << (H_FULL - HP)) - 1);
    *idx_leaf = d[MD_BYTES + TREE_BYTES] & ((1u << HP) - 1);
}

int pnp_slh_sign(uint8_t sig[PNP_SLH_SIG], const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                 const uint8_t sk[PNP_SLH_SK], const uint8_t *addrnd)
{
    if (ctxlen > PNP_SLH_CTX_MAX)
        return -1;
    const uint8_t *pk = sk + 2 * N;
    struct keys ks = {pk, sk};
    /* Algorithm 19, slh_sign_internal. R = PRF_msg(SK.prf, opt_rand, M') */
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, sk + N, N);
    pnp_keccak_absorb(&s, addrnd ? addrnd : pk, N);
    absorb_mprime(&s, ctx, ctxlen, m, mlen);
    pnp_keccak_squeeze(&s, sig, N);
    pnp_keccak_wipe(&s);

    uint8_t md[MD_BYTES], pk_fors[N];
    uint64_t idx_tree;
    uint32_t idx_leaf;
    digest(md, &idx_tree, &idx_leaf, sig, pk, ctx, ctxlen, m, mlen);
    adrs a;
    memset(&a, 0, sizeof a);
    set_tree(&a, idx_tree);
    set_type_clear(&a, FORS_TREE);
    set_keypair(&a, idx_leaf);
    fors_sign(sig + N, md, &ks, &a);
    fors_pk_from_sig(pk_fors, sig + N, md, &ks, &a);
    ht_sign(sig + N + FORS_SIG, pk_fors, &ks, idx_tree, idx_leaf);
    return 0;
}

int pnp_slh_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx,
                   size_t ctxlen, const uint8_t pk[PNP_SLH_PK])
{
    /* Algorithm 20, slh_verify_internal */
    if (siglen != PNP_SLH_SIG || ctxlen > PNP_SLH_CTX_MAX)
        return 0;
    struct keys ks = {pk, NULL};
    uint8_t md[MD_BYTES], pk_fors[N];
    uint64_t idx_tree;
    uint32_t idx_leaf;
    digest(md, &idx_tree, &idx_leaf, sig, pk, ctx, ctxlen, m, mlen);
    adrs a;
    memset(&a, 0, sizeof a);
    set_tree(&a, idx_tree);
    set_type_clear(&a, FORS_TREE);
    set_keypair(&a, idx_leaf);
    fors_pk_from_sig(pk_fors, sig + N, md, &ks, &a);
    return ht_verify(pk_fors, sig + N + FORS_SIG, &ks, idx_tree, idx_leaf, pk + N);
}
