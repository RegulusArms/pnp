/* The two layers of a PNP Remote package, each in a process of its own (rlayer.h has the outline; docs/remote.md
 * "Two layers" says why, docs/remote-format.md "Packages" gives the bytes).
 *
 * Why two layers when the four KEMs are already combined: the KEMs are independent mathematically, but the code
 * that joins them isn't. With one combiner, one cipher and one MAC, a single mistake there (a length, an offset,
 * a key passed twice) would expose every package however strong the KEMs, and every package would still decrypt
 * fine, so nothing would show it. Here each layer has its own combiner, cipher and MAC, written on different
 * primitives (SHA-3 and ChaCha20 inside; BLAKE2b outside), so one such mistake exposes one layer, and the other
 * still needs its two KEMs broken. The layers' keystreams are added (XORed) with independent keys, so the sum is
 * as unpredictable as the better of the two.
 *
 * Each layer runs in processes of its own (rlayer.h has the three tiers: main, a parent per layer forked before any
 * secret exists, a worker per package), so a bug in one layer's code, or in the main process's parsing of what it
 * reads, can't read the other layer's key out of memory: the key never exists outside its own worker. They talk to
 * the main process over two pipes each (the early seccomp filter refuses every socket call, socketpair included),
 * with every other file closed, under their own filters (pnp_sandbox_layer, pnp_sandbox_worker). */
#define _GNU_SOURCE
#include "rlayer.h"

#include "blake2b.h"
#include "chacha20.h"
#include "mac.h"
#include "sandbox.h"
#ifdef PNP_XCHECK
#include "xcheck.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

extern volatile sig_atomic_t pnp_stop;

/* the largest message: McEliece's public key (1.36 MB) with X25519's, a container chunk, or private keys || clear
 * header || pkh */
#define RL_MAX ((size_t)PNP_MCE_PK + (128 << 10))

static const char *const ROLE[2] = {"inner", "outer"};

/* offsets in the clear header (remote.h): magic, bundle ID, key number, then the four ciphertexts */
#define H_MCE 28
#define H_FR (H_MCE + PNP_MCE_CT)
#define H_ML (H_FR + PNP_FRODO_CT)
#define H_EPK (H_ML + PNP_MLKEM_CT)

static void put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}
static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* ---------------------------------------------------------------- the combiners and the outer keystream */

int rl_combine_inner(uint8_t k[RL_IKEYS], const uint8_t ss_fr[32], const uint8_t ss_ml[32],
                     const uint8_t hdr[RM2_PKG_HDR], const uint8_t pkh[96])
{
    /* SHAKE256("PNP Remote v2 inner" || FrodoKEM's secret || ML-KEM's || the clear header (every ciphertext) ||
     * SHA3-256 of FrodoKEM's and ML-KEM's public keys), 128 bytes */
    static const char dom[] = "PNP Remote v2 inner";
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, dom, sizeof dom - 1);
    pnp_keccak_absorb(&s, ss_fr, 32);
    pnp_keccak_absorb(&s, ss_ml, 32);
    pnp_keccak_absorb(&s, hdr, RM2_PKG_HDR);
    pnp_keccak_absorb(&s, pkh + 32, 64);
    pnp_keccak_squeeze(&s, k, RL_IKEYS);
    pnp_keccak_wipe(&s);
    int a = pnp_mac_key_fix(k + 32), b = pnp_mac_key_fix(k + 80);
    return a < 0 || b < 0 ? -1 : 0;
}

void rl_combine_outer(uint8_t k[RL_OKEYS], const uint8_t ss_mce[32], const uint8_t ss_x[32],
                      const uint8_t hdr[RM2_PKG_HDR], const uint8_t pkh[96], const uint8_t xpk[32])
{
    /* prk = BLAKE2b-512("PNP Remote v2 outer" || McEliece's secret || X25519's || the clear header (every ciphertext,
     * X25519's ephemeral key among them) || SHA3-256 of McEliece's public key || the recipient's X25519 key); then
     * each key = keyed BLAKE2b-256(prk, its name). No Keccak: if pnp's SHA-3 were wrong, the three post-quantum
     * secrets could be too, and X25519's would still reach this layer's key through other code. (The McEliece key's
     * SHA3-256 is only a label here: it binds the key, it doesn't hide anything.) X25519's public keys go in raw,
     * as X-Wing does: a DH secret alone isn't bound to the exchange. */
    static const char dom[] = "PNP Remote v2 outer";
    static const char *const name[3] = {"stream", "tag", "sealed tag"};
    uint8_t prk[64];
    struct pnp_blake2b s;
    pnp_blake2b_init(&s, 64);
    pnp_blake2b_update(&s, dom, sizeof dom - 1);
    pnp_blake2b_update(&s, ss_mce, 32);
    pnp_blake2b_update(&s, ss_x, 32);
    pnp_blake2b_update(&s, hdr, RM2_PKG_HDR);
    pnp_blake2b_update(&s, pkh, 32);
    pnp_blake2b_update(&s, xpk, 32);
    pnp_blake2b_final(&s, prk);
    for (int i = 0; i < 3; i++) {
        pnp_blake2b_init_key(&s, 32, prk, sizeof prk);
        pnp_blake2b_update(&s, name[i], strlen(name[i]));
        pnp_blake2b_final(&s, k + 32 * i);
    }
    explicit_bzero(prk, sizeof prk);
}

void rl_outer_block(uint8_t out[64], const uint8_t key[32], uint8_t nonce, uint64_t ctr)
{
    uint8_t m[9];
    m[0] = nonce;
    for (int i = 0; i < 8; i++)
        m[1 + i] = (uint8_t)(ctr >> (8 * i));
    struct pnp_blake2b s;
    pnp_blake2b_init_key(&s, 64, key, 32);
    pnp_blake2b_update(&s, m, sizeof m);
    pnp_blake2b_final(&s, out);
}

/* the outer keystream, one keyed BLAKE2b compression per 64 bytes (the key block is compressed once, in keyed) */
struct ostream {
    struct pnp_blake2b keyed;
    uint64_t ctr;
    uint8_t nonce, blk[64];
    unsigned used; /* bytes of blk used; 64 = need the next block */
};

static void os_init(struct ostream *o, const uint8_t key[32], uint8_t nonce)
{
    pnp_blake2b_init_key(&o->keyed, 64, key, 32);
    pnp_blake2b_key_block(&o->keyed);
    o->ctr = 0, o->nonce = nonce, o->used = 64;
}

static void os_xor(struct ostream *o, uint8_t *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (o->used == 64) {
            uint8_t m[9];
            m[0] = o->nonce;
            for (int j = 0; j < 8; j++)
                m[1 + j] = (uint8_t)(o->ctr >> (8 * j));
            struct pnp_blake2b s = o->keyed;
            pnp_blake2b_update(&s, m, sizeof m);
            pnp_blake2b_final(&s, o->blk);
            o->ctr++, o->used = 0;
        }
        buf[i] ^= o->blk[o->used++];
    }
}

/* ---------------------------------------------------------------- one layer, as its process holds it */

struct layer {
    int role, keyed, have_sealed, have_ss;
    uint8_t hdr[RM2_PKG_HDR];
    uint8_t k[RL_IKEYS];   /* inner: RL_IKEYS; outer: the first RL_OKEYS */
    uint8_t ss[2][32];     /* the layer's two secrets, between RL_ENCAPS and RL_BIND */
    uint8_t sealed[RM2_SEALED]; /* this layer's encrypted sealed header, for the container's tag */
    struct pnp_mac mac;           /* inner */
    struct pnp_chacha20 cc;       /* inner */
    struct pnp_blake2b tag;       /* outer */
    struct ostream os;            /* outer */
    struct pnp_rng *rng;
#ifdef PNP_XCHECK
    struct xc_layer xc;
#endif
#ifdef PNP_TEST
    uint8_t tss[2][32]; /* test builds: the two secrets, masked with tmask, for RL_END's check (rl_scan) */
    uint8_t tmask[32];
#endif
};

/* RL_RESET and RL_END: keys, secrets, stream and tag state, gone; role and random sources stay */
static void layer_wipe(struct layer *L)
{
    int role = L->role;
    struct pnp_rng *rng = L->rng;
#ifdef PNP_XCHECK
    xc_layer_wipe(&L->xc);
#endif
    explicit_bzero(L, sizeof *L);
    L->role = role, L->rng = rng;
}

static void stream_begin(struct layer *L, uint8_t nonce)
{
    if (L->role == RL_INNER) {
        uint8_t iv[12] = {0};
        iv[0] = nonce;
        pnp_chacha20_init(&L->cc, L->k, iv);
    } else {
        os_init(&L->os, L->k, nonce);
    }
}

static void stream_xor(struct layer *L, uint8_t *b, size_t n)
{
    if (L->role == RL_INNER)
        pnp_chacha20_xor(&L->cc, b, n);
    else
        os_xor(&L->os, b, n);
}

static void tag_feed(struct layer *L, const uint8_t *b, size_t n)
{
    if (L->role == RL_INNER)
        pnp_mac_feed(&L->mac, b, n);
    else
        pnp_blake2b_update(&L->tag, b, n);
}

/* the sealed header's tag: inner, the one-time MAC under its own key, XOR its pad; outer, keyed BLAKE2b-128 */
static void sealed_tag(struct layer *L, const uint8_t *enc, uint8_t t[RL_TAG])
{
    if (L->role == RL_INNER) {
        struct pnp_mac m;
        pnp_mac_init(&m, L->k + 80);
        pnp_mac_feed(&m, enc, RM2_SEALED);
        pnp_mac_final(&m, t);
        for (int i = 0; i < RL_TAG; i++)
            t[i] ^= L->k[112 + i];
        explicit_bzero(&m, sizeof m);
    } else {
        struct pnp_blake2b b;
        pnp_blake2b_init_key(&b, RL_TAG, L->k + 64, 32);
        pnp_blake2b_update(&b, enc, RM2_SEALED);
        pnp_blake2b_final(&b, t);
    }
}

struct rngc {
    struct pnp_rng *rng;
    int failed;
    char *err;
    size_t errlen;
#ifdef PNP_XCHECK
    struct xc_rec *rec; /* the bytes drawn, so liboqs can be given the same */
#endif
};

static void mce_rnd(void *ctx, uint8_t *out, size_t n)
{
    struct rngc *c = ctx;
    if (c->failed || pnp_rng_fill(c->rng, out, n, c->err, c->errlen) < 0) {
        c->failed = 1;
        memset(out, 0, n);
    }
#ifdef PNP_XCHECK
    xc_rec_add(c->rec, out, n);
#endif
}

#define FAIL(code, ...) (snprintf(err, errlen, __VA_ARGS__), (code))

/* one operation; returns 0 or an RL_* result with err filled in */
static int layer_op(struct layer *L, int op, const uint8_t *in, size_t n, uint8_t *out, size_t *outlen, char *err,
                    size_t errlen)
{
    *outlen = 0;
    int inner = L->role == RL_INNER;
    switch (op) {
    case RL_ENCAPS: {
        if (!L->rng || n != (inner ? PNP_FRODO_PK + PNP_MLKEM_PK : PNP_MCE_PK + PNP_X25519_LEN))
            return FAIL(RL_FAIL, "bad request");
        uint8_t rnd[96];
#ifdef PNP_XCHECK
        struct xc_rec rec;
        xc_rec_init(&rec);
#endif
        if (inner) {
            /* FrodoKEM then ML-KEM: ct_fr || ct_ml */
            if (pnp_rng_fill(L->rng, rnd, PNP_FRODO_ENCAPS_RND, err, errlen) < 0)
                return RL_SOURCE;
#ifdef PNP_XCHECK
            xc_rec_add(&rec, rnd, PNP_FRODO_ENCAPS_RND);
#endif
            pnp_frodo_encaps(out, L->ss[0], in, rnd);
            if (pnp_rng_fill(L->rng, rnd, PNP_MLKEM_ENCAPS_RND, err, errlen) < 0)
                return RL_SOURCE;
#ifdef PNP_XCHECK
            xc_rec_add(&rec, rnd, PNP_MLKEM_ENCAPS_RND);
#endif
            if (pnp_mlkem_encaps(out + PNP_FRODO_CT, L->ss[1], in + PNP_FRODO_PK, rnd) < 0)
                return FAIL(RL_BADKEY, "the bundle's ML-KEM key is damaged");
            *outlen = PNP_FRODO_CT + PNP_MLKEM_CT;
        } else {
            /* McEliece, then X25519 with an ephemeral key used once: ct_mce || ephemeral public key */
            struct rngc rc = {L->rng, 0, err, errlen
#ifdef PNP_XCHECK
                              , &rec
#endif
            };
            pnp_mce_encaps(out, L->ss[0], in, mce_rnd, &rc);
            if (rc.failed)
                return RL_SOURCE;
            uint8_t esk[PNP_X25519_LEN];
            if (pnp_rng_fill(L->rng, esk, sizeof esk, err, errlen) < 0)
                return RL_SOURCE;
#ifdef PNP_XCHECK
            xc_rec_add(&rec, esk, sizeof esk);
#endif
            pnp_x25519_base(out + PNP_MCE_CT, esk);
            int r = pnp_x25519(L->ss[1], esk, in + PNP_MCE_PK);
            explicit_bzero(esk, sizeof esk);
            if (r < 0)
                return FAIL(RL_LOWORDER, "the bundle's X25519 key is of low order (the shared secret would be zero)");
            *outlen = PNP_MCE_CT + PNP_X25519_LEN;
        }
        explicit_bzero(rnd, sizeof rnd);
        L->have_ss = 1;
#ifdef PNP_XCHECK
        int x = xc_encaps(&L->xc, L->role, in, &rec, out, &L->ss[0][0], err, errlen);
        xc_rec_wipe(&rec);
        if (x < 0)
            return RL_FAIL;
#endif
        return 0;
    }
    case RL_BIND:
    case RL_DECAPS: {
        const uint8_t *hdr, *pkh, *xpk;
        uint8_t xpk_own[PNP_X25519_LEN];
        size_t skl = inner ? PNP_FRODO_SK + PNP_MLKEM_SK : PNP_MCE_SK + PNP_X25519_LEN;
        if (op == RL_BIND) {
            if (!L->have_ss || n != RM2_PKG_HDR + 96 + PNP_X25519_LEN)
                return FAIL(RL_FAIL, "bad request");
            hdr = in, pkh = in + RM2_PKG_HDR, xpk = pkh + 96;
        } else {
            if (n != skl + RM2_PKG_HDR + 96)
                return FAIL(RL_FAIL, "bad request");
            hdr = in + skl, pkh = hdr + RM2_PKG_HDR, xpk = xpk_own;
            if (inner) {
                pnp_frodo_decaps(L->ss[0], hdr + H_FR, in);
                if (pnp_mlkem_decaps(L->ss[1], hdr + H_ML, in + PNP_FRODO_SK) < 0)
                    return FAIL(RL_BADKEY, "the key is damaged (or the passphrase was wrong)");
            } else {
                pnp_mce_decaps(L->ss[0], hdr + H_MCE, in);
                if (pnp_x25519(L->ss[1], in + PNP_MCE_SK, hdr + H_EPK) < 0)
                    return FAIL(RL_LOWORDER, "its X25519 key is of low order (the shared secret would be zero)");
                pnp_x25519_base(xpk_own, in + PNP_MCE_SK);
            }
#ifdef PNP_XCHECK
            if (xc_decaps(&L->xc, L->role, in, hdr, pkh, &L->ss[0][0], err, errlen) < 0)
                return RL_FAIL;
#endif
        }
        memcpy(L->hdr, hdr, RM2_PKG_HDR);
#ifdef PNP_TEST
        if (getrandom(L->tmask, 32, 0) != 32)
            return FAIL(RL_FAIL, "getrandom");
        for (int j = 0; j < 2; j++)
            for (int b = 0; b < 32; b++)
                L->tss[j][b] = L->ss[j][b] ^ L->tmask[b];
#endif
        int r = 0;
        if (inner)
            r = rl_combine_inner(L->k, L->ss[0], L->ss[1], hdr, pkh);
        else
            rl_combine_outer(L->k, L->ss[0], L->ss[1], hdr, pkh, xpk);
        explicit_bzero(L->ss, sizeof L->ss);
        L->have_ss = 0;
        if (r < 0)
            return FAIL(RL_UNUSABLE, "an unusable key came out of the inner combiner (chance 2^-125)");
#ifdef PNP_XCHECK
        if (xc_keys(&L->xc, L->role, hdr, pkh, xpk, L->k, err, errlen) < 0)
            return RL_FAIL;
#endif
        L->keyed = 1;
        return 0;
    }
    }
    if (!L->keyed)
        return FAIL(RL_FAIL, "bad request (no key yet)");
    switch (op) {
    case RL_BEGIN:
        stream_begin(L, 0);
        if (inner)
            pnp_mac_init(&L->mac, L->k + 32);
        else
            pnp_blake2b_init_key(&L->tag, RL_TAG, L->k + 32, 32);
        tag_feed(L, L->hdr, RM2_PKG_HDR);
#ifdef PNP_XCHECK
        xc_begin(&L->xc, L->role);
#endif
        return 0;
    case RL_ENC:
    case RL_DEC:
    case RL_MAC:
        if (op != RL_ENC)
            tag_feed(L, in, n);
        if (op != RL_MAC) {
            memcpy(out, in, n);
            stream_xor(L, out, n);
            *outlen = n;
        }
        if (op == RL_ENC)
            tag_feed(L, out, n);
#ifdef PNP_XCHECK
        if (xc_chunk(&L->xc, L->role, op, in, op == RL_MAC ? NULL : out, n, err, errlen) < 0)
            return RL_FAIL;
#endif
        return 0;
    case RL_SEAL:
    case RL_UNSEAL: {
        if (n != RM2_SEALED + (op == RL_UNSEAL ? RL_TAG : 0))
            return FAIL(RL_FAIL, "bad request");
        uint8_t t[RL_TAG];
        struct pnp_chacha20 cc_save; /* the container's stream is kept: the sealed header has its own (nonce 1) */
        struct ostream os_save;
        if (op == RL_UNSEAL) {
            sealed_tag(L, in, t);
            if (pnp_mac_tag_cmp(t, in + RM2_SEALED) != 0)
                return FAIL(RL_BADTAG, "the %s layer's tag on the sealed header doesn't match", ROLE[L->role]);
            memcpy(L->sealed, in, RM2_SEALED);
        }
        memcpy(out, in, RM2_SEALED);
        cc_save = L->cc, os_save = L->os;
        stream_begin(L, 1);
        stream_xor(L, out, RM2_SEALED);
        L->cc = cc_save, L->os = os_save;
        explicit_bzero(&cc_save, sizeof cc_save);
        explicit_bzero(&os_save, sizeof os_save);
        *outlen = RM2_SEALED;
        if (op == RL_SEAL) {
            memcpy(L->sealed, out, RM2_SEALED);
            sealed_tag(L, out, out + RM2_SEALED);
            *outlen += RL_TAG;
        }
#ifdef PNP_XCHECK
        if (xc_seal(&L->xc, L->role, op, in, out, err, errlen) < 0)
            return RL_FAIL;
#endif
        L->have_sealed = 1;
        return 0;
    }
    case RL_FINAL: {
        if (!L->have_sealed || (n != 0 && n != RL_TAG))
            return FAIL(RL_FAIL, "bad request");
        uint8_t t[RL_TAG];
        tag_feed(L, L->sealed, RM2_SEALED);
        if (inner) {
            pnp_mac_final(&L->mac, t);
            for (int i = 0; i < RL_TAG; i++)
                t[i] ^= L->k[64 + i];
        } else {
            pnp_blake2b_final(&L->tag, t);
        }
#ifdef PNP_XCHECK
        if (xc_final(&L->xc, L->role, t, err, errlen) < 0)
            return RL_FAIL;
#endif
        if (n == 0) {
            memcpy(out, t, RL_TAG);
            *outlen = RL_TAG;
            return 0;
        }
        return pnp_mac_tag_cmp(t, in) == 0 ? 0 : FAIL(RL_BADTAG, "the %s layer's tag doesn't match", ROLE[L->role]);
    }
    }
    return FAIL(RL_FAIL, "bad request (operation %d)", op);
}

/* ---------------------------------------------------------------- the pipes */

#define FH 9 /* a frame's header: op or status, LE32 length, LE32 counter */

/* All of n bytes, or -1. An interrupted call is retried whatever the reason: an exchange is never left half done
 * (pnp_stop is checked between calls, by the callers), so the pipes stay in step. */
static int write_all(int fd, const void *b, size_t n)
{
    const uint8_t *p = b;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        p += w, n -= (size_t)w;
    }
    return 0;
}

/* exactly n bytes; 0, -1 on an error, -2 at the end of the pipe before any byte */
static int read_all(int fd, void *b, size_t n)
{
    uint8_t *p = b;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return -1;
        if (r == 0) {
            errno = EPIPE;
            return got ? -1 : -2;
        }
        got += (size_t)r;
    }
    return 0;
}

static int put_frame(int fd, int op, uint32_t ctr, const void *a, size_t al, const void *b, size_t bl)
{
    uint8_t h[FH];
    h[0] = (uint8_t)op;
    put32(h + 1, (uint32_t)(al + bl));
    put32(h + 5, ctr);
    return write_all(fd, h, FH) < 0 || (al && write_all(fd, a, al) < 0) || (bl && write_all(fd, b, bl) < 0) ? -1 : 0;
}

/* where the first counter starts (0; test builds can move it to try the wrap from 0xffffffff to 0) */
static uint32_t ctr_start(void)
{
#ifdef PNP_TEST
    const char *s = getenv("PNP_TEST_LAYER_CTR");
    if (s)
        return (uint32_t)strtoul(s, NULL, 0);
#endif
    return 0;
}

/* ---------------------------------------------------------------- a layer process (parent or worker) */

/* This process's own state. Each layer process has its own copy (fork copies it); the main process never sets it. */
static struct layer *L;
static uint8_t *region, *ibuf, *obuf; /* the region: struct layer, then the two buffers */
static size_t region_len;
static int lin = -1, lout = -1;
#ifdef PNP_TEST
static int maps_fd = -1; /* the parent's /proc/self/maps, opened before its filter (PNP_TEST_LAYER_SCAN) */
static uintptr_t brk0;   /* the parent's heap end at start: the worker checks it hasn't grown */
static long hook_at(const char *var)
{
    const char *v = getenv(var); /* "inner:N" or "outer:N" */
    return v && !strncmp(v, ROLE[L->role], 5) && v[5] == ':' ? strtol(v + 6, NULL, 10) : 0;
}
static size_t probe(uint8_t *in, size_t n, uint8_t *out, size_t cap, int parent);
#endif

/* one request into ibuf: its op, length and counter; -1 at the end of the pipe or on any error */
static int get_req(int *op, size_t *n, uint32_t *ctr)
{
    uint8_t h[FH];
    if (read_all(lin, h, FH) < 0)
        return -1;
    *op = h[0], *n = get32(h + 1), *ctr = get32(h + 5);
    return *n > RL_MAX || read_all(lin, ibuf, *n) < 0 ? -1 : 0;
}

/* A worker: one package, from the parent's RL_PACKAGE (pctr: its counter, echoed in the answer) to RL_END. It never
 * returns: RL_END ends it with 0 once the answer is written, anything else with an error, which ends its parent
 * too. inproc (test builds, PNP_TEST_NO_WORKER): the parent itself, returning at RL_END, to show what the worker
 * is for. */
static int serve(uint32_t pctr, int inproc)
{
    if (!inproc) {
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        prctl(PR_SET_NAME, L->role == RL_INNER ? "pnp inner pkg" : "pnp outer pkg", 0, 0, 0);
        madvise(region, region_len, MADV_DONTDUMP); /* inherited, but said again */
        mlock(L, sizeof *L);                        /* locks aren't inherited */
        pnp_sandbox_worker();
    }
    if (put_frame(lout, 0, pctr, NULL, 0, NULL, 0) < 0)
        _exit(6);
    char err[512];
    uint32_t prev = ctr_start() - 1u;
#ifdef PNP_TEST
    long crash_at = hook_at("PNP_TEST_LAYER_CRASH"), big_at = hook_at("PNP_TEST_LAYER_OVERSIZE"),
         ctr_at = hook_at("PNP_TEST_LAYER_BADCTR");
    long ops = 0;
#endif
    for (;;) {
        int op, st = 0;
        size_t n, olen = 0;
        uint32_t ctr;
        if (get_req(&op, &n, &ctr) < 0)
            _exit(6);
        if (ctr != prev + 1u) /* out of step: stop rather than take a frame for another */
            _exit(7);
        prev = ctr;
#ifdef PNP_TEST
        ops++;
        if (crash_at && ops == crash_at)
            _exit(9);
#endif
        err[0] = 0;
        switch (op) {
        case RL_RESET:
            layer_wipe(L);
            break;
        case RL_END: {
#ifdef PNP_TEST
            /* what this package derived, masked, for the next package's worker and the parent to look for (rl_scan);
             * then this one's own memory is scanned for it once wiped, and the answer says what was found */
            uint8_t *q = obuf;
            int keys = L->role == RL_INNER ? RL_IKEYS / 32 : RL_OKEYS / 32;
            memcpy(q, L->tmask, 32);
            q[32] = (uint8_t)(2 + keys);
            q += 33;
            for (int j = 0; j < 2; j++, q += 32)
                memcpy(q, L->tss[j], 32);
            for (int j = 0; j < keys; j++, q += 32)
                for (int b = 0; b < 32; b++)
                    q[b] = L->k[32 * j + b] ^ L->tmask[b];
            olen = (size_t)(q - obuf);
#endif
            layer_wipe(L);
            explicit_bzero(ibuf, RL_MAX);
#ifdef PNP_TEST
            if (getenv("PNP_TEST_LAYER_SCAN")) { /* this process, after the wipe: none may be left */
                uint8_t req[1 + 4 + 16 * (1 + 8 + 64)];
                size_t m = 0, cnt = obuf[32];
                req[m++] = 1, put32(req + m, (uint32_t)cnt), m += 4;
                for (size_t j = 0; j < cnt; j++) {
                    req[m] = (uint8_t)(100 + j), memset(req + m + 1, 0, 8);
                    memcpy(req + m + 9, obuf + 33 + 32 * j, 32), memcpy(req + m + 41, obuf, 32);
                    m += 73;
                }
                olen += probe(req, m, obuf + olen, 4096, inproc);
            }
#endif
            explicit_bzero(obuf + olen, RL_MAX - olen);
            if (put_frame(lout, 0, ctr, obuf, olen, NULL, 0) < 0)
                _exit(6);
            explicit_bzero(obuf, olen);
            if (inproc)
                return 0;
            _exit(0); /* never back to reading: the next frame is the parent's */
        }
        case RL_PACKAGE:
        case RL_QUIT:
            _exit(8); /* the parent's frames, here: out of step */
#ifdef PNP_TEST
        case RL_PROBE:
            olen = probe(ibuf, n, obuf, RL_MAX, inproc);
            break;
#endif
        default:
            st = layer_op(L, op, ibuf, n, obuf, &olen, err, sizeof err);
        }
        if (st) { /* the reason instead of output */
            olen = strlen(err);
            memcpy(obuf, err, olen);
        }
#ifdef PNP_TEST
        if (big_at && ops == big_at) /* test hook: more than any request allows */
            olen = RL_MAX, st = 0;
        if (ctr_at && ops == ctr_at) /* test hook: a reply out of step */
            ctr++;
#endif
        if (put_frame(lout, st, ctr, obuf, olen, NULL, 0) < 0)
            _exit(6);
        explicit_bzero(ibuf, n);
        explicit_bzero(obuf, olen);
        if (st == RL_SOURCE) /* a source failed: this run must not use it again (the parent exits with this) */
            _exit(10);
    }
}

/* A layer's parent, forked by rl_boot before any secret exists. It holds no package data, ever: for each package
 * it forks a worker and waits for it, without touching the pipes until the worker has exited (rlayer.h). */
static __attribute__((noreturn)) void layer_parent(int role, int in, int out, struct pnp_rng *rng)
{
    /* Ctrl-C reaches the whole process group: the main process finishes the exchange in hand and stops the run,
     * and this one then sees its pipe end; a write to a pipe whose reader is gone gives EPIPE, not a signal */
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    prctl(PR_SET_NAME, role == RL_INNER ? "pnp inner" : "pnp outer", 0, 0, 0);
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    lin = in, lout = out;
    /* every file closed but the two pipes and (encrypting) the random sources: nothing else to read or leak to,
     * the other layer's pipes among them */
    int keep[3 + PNP_MAX_SOURCES], nk = 0;
    keep[nk++] = in, keep[nk++] = out;
#ifdef PNP_TEST
    /* test builds, for the memory checks: this process's mappings, which are also each worker's (fork copies them) */
    if (getenv("PNP_TEST_LAYER_SCAN") || getenv("PNP_TEST_LAYER_DUMP"))
        maps_fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (maps_fd >= 0)
        keep[nk++] = maps_fd;
#endif
    for (int i = 0; rng && i < rng->count; i++)
        if (rng->src[i].fd >= 0)
            keep[nk++] = rng->src[i].fd;
    for (int i = 1; i < nk; i++) /* sorted, for closing the gaps between them */
        for (int j = i; j > 0 && keep[j - 1] > keep[j]; j--) {
            int t = keep[j];
            keep[j] = keep[j - 1], keep[j - 1] = t;
        }
    int lo = 0;
    for (int i = 0; i <= nk; i++) {
        int hi = i < nk ? keep[i] - 1 : 1 << 20;
        if (hi >= lo && close_range((unsigned)lo, (unsigned)hi, 0) < 0)
            for (int fd = lo; fd <= hi && fd < 65536; fd++)
                close(fd);
        if (i < nk)
            lo = keep[i] + 1;
    }
    /* the keys and buffers: out of swap where the limit allows, out of core dumps (pnp is non-dumpable anyway).
     * Not MADV_WIPEONFORK: each worker needs the role and the sources set here, and the parent holds nothing else. */
    region_len = sizeof(struct layer) + 2 * RL_MAX;
    region = mmap(NULL, region_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED)
        _exit(1);
    madvise(region, region_len, MADV_DONTDUMP);
    L = (struct layer *)region;
    mlock(L, sizeof *L);
    ibuf = region + sizeof *L, obuf = ibuf + RL_MAX;
    L->role = role, L->rng = rng;
#ifdef PNP_XCHECK
    xc_layer_init(&L->xc);
#endif
#ifdef PNP_TEST
    brk0 = (uintptr_t)sbrk(0);
    long fail_at = hook_at("PNP_TEST_FORK_FAIL"), forks = 0;
    int no_worker = getenv("PNP_TEST_NO_WORKER") != NULL;
#endif
    pnp_sandbox_layer();
    uint32_t prev = ctr_start() - 1u;
    for (;;) {
        int op;
        size_t n;
        uint32_t ctr;
        if (get_req(&op, &n, &ctr) < 0)
            break; /* the main process has gone: so does this one */
        if (ctr != prev + 1u)
            _exit(3);
        prev = ctr;
        if (op == RL_QUIT)
            break;
#ifdef PNP_TEST
        if (op == RL_PROBE) {
            size_t olen = probe(ibuf, n, obuf, RL_MAX, 1);
            if (put_frame(lout, 0, ctr, obuf, olen, NULL, 0) < 0)
                _exit(6);
            explicit_bzero(obuf, olen);
            continue;
        }
#endif
        if (op != RL_PACKAGE || n)
            _exit(4);
#ifdef PNP_TEST
        if (no_worker) { /* test hook: the package in this process, as the mutation the worker answers */
            serve(ctr, 1);
            continue;
        }
        pid_t pid = fail_at && ++forks == fail_at ? (errno = EAGAIN, -1) : fork();
#else
        pid_t pid = fork();
#endif
        if (pid < 0) { /* no worker: the answer is the parent's, and the pair goes on */
            char why[128];
            int m = snprintf(why, sizeof why, "can't start the %s layer's worker process: %s", ROLE[role],
                             strerror(errno));
            if (put_frame(lout, RL_NOFORK, ctr, why, (size_t)m, NULL, 0) < 0)
                _exit(6);
            continue;
        }
        if (pid == 0)
            _exit(serve(ctr, 0));
        /* the worker answers RL_PACKAGE and reads every frame until its RL_END: not a byte of the pipes here */
        int status;
        while (waitpid(pid, &status, 0) < 0)
            if (errno != EINTR)
                _exit(5);
        if (WIFSIGNALED(status)) { /* the worker's end is this process's: main then sees the pipes close */
            raise(WTERMSIG(status));
            _exit(128 + WTERMSIG(status));
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status))
            _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 5);
    }
    explicit_bzero(region, region_len);
    _exit(0);
}

/* ---------------------------------------------------------------- test builds: what a layer process holds */

#ifdef PNP_TEST
/* RL_PROBE's three kinds (the request's first byte):
 *   0  what the process can still open, and which files it has open (PNP_TEST_LAYER_PROBE)
 *   1  a scan of its memory for markers, each sent as (marker XOR mask, mask), so the marker itself is never
 *      worked out here (a copy made by the scan would be found by it): id (1), address (8, 0 = none), masked (32),
 *      mask (32), repeated; then optionally a planted marker (plain 32, masked 32, mask 32), which arrives as
 *      ordinary input and must be found, or the scan isn't working. Answers "clean", "FOUND id..." or "FAILED: why"
 *      (any read that fails, except at the end of the stack, fails the scan: a refused read never looks clean).
 *   2  a dump of every writable mapping, for tests/remote/pkg.sh's comparison of three runs ("DUMP", then address
 *      (8), length (8) and the bytes, repeated).
 * The mappings come from the parent's /proc/self/maps (opened before its filter); a worker's are the same apart
 * from what it changed afterwards: its stack may have grown (read below the listed start until it ends), and its
 * heap mustn't have (checked). The probe's own buffers (ibuf, obuf) are left out. */
struct span {
    uintptr_t lo, hi;
    int w;
};
static volatile uint8_t planted[32]; /* the planted marker's copy, held as any input is */

static int rd(uintptr_t a, void *dst, size_t n)
{
    struct iovec l = {dst, n}, r = {(void *)a, n};
    ssize_t got = process_vm_readv(getpid(), &l, 1, &r, 1, 0);
    if (got == (ssize_t)n)
        return 0;
    if (got >= 0)
        errno = EFAULT;
    return -1;
}

/* the readable mappings: up to max in sp, the stack's and the heap's ends; -1 if they can't be read */
static int list_maps(struct span *sp, int max, uintptr_t *slo, uintptr_t *shi, uintptr_t *hhi)
{
    static char text[64 << 10];
    size_t got = 0;
    ssize_t r = 0;
    int n = 0;
    if (maps_fd < 0)
        return -1;
    while (got < sizeof text - 1 && (r = pread(maps_fd, text + got, sizeof text - 1 - got, (off_t)got)) > 0)
        got += (size_t)r;
    if (r < 0)
        return -1;
    text[got] = 0;
    *slo = *shi = *hhi = 0;
    for (char *line = text, *nl; *line && n < max; line = nl + 1) {
        nl = strchr(line, '\n');
        if (!nl)
            break;
        *nl = 0;
        unsigned long lo, hi;
        char perms[8];
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3 || perms[0] != 'r' || strstr(line, "[vvar") ||
            strstr(line, "[vsyscall]"))
            continue;
        if (strstr(line, "[stack]"))
            *slo = lo, *shi = hi;
        if (strstr(line, "[heap]"))
            *hhi = hi;
        sp[n++] = (struct span){lo, hi, perms[1] == 'w'};
    }
    return n;
}

static int excluded(uintptr_t a) { return a >= (uintptr_t)ibuf && a < (uintptr_t)obuf + RL_MAX; }

#define MK_LEN 73 /* one marker in a request: id (1), address (8), masked (32), mask (32) */

static void scan_buf(uintptr_t a, const uint8_t *scratch, size_t len, size_t upto, const uint8_t *mks, size_t nmk,
                     int *found)
{
    for (size_t i = 0; i + 32 <= len && i < upto; i++) {
        if (excluded(a + i))
            continue;
        for (size_t j = 0; j < nmk; j++) {
            const uint8_t *m = mks + MK_LEN * j, *masked = m + 9, *mask = m + 41;
            size_t b = 0;
            while (b < 32 && (uint8_t)(scratch[i + b] ^ mask[b]) == masked[b])
                b++;
            if (b == 32)
                found[j] = 1;
        }
    }
}

/* scans [lo, hi) for any marker; 0, or -1 when a read fails (errno). A stretch that faults is read a page at a time,
 * and pages nobody can read (guard pages: glibc 2.42 and later guard thread stacks with MADV_GUARD_INSTALL, which
 * leaves them listed as readable) are skipped; any other error fails the scan. */
static int scan_span(uintptr_t lo, uintptr_t hi, const uint8_t *mks, size_t nmk, int *found, uint8_t *scratch)
{
    const size_t S = 64 << 10;
    for (uintptr_t a = lo; a < hi; a += S) {
        size_t len = hi - a < S + 31 ? hi - a : S + 31;
        if (rd(a, scratch, len) == 0) {
            scan_buf(a, scratch, len, S, mks, nmk, found);
            continue;
        }
        if (errno != EFAULT)
            return -1;
        for (uintptr_t pg = a; pg < a + S && pg < hi; pg += 4096) {
            if (rd(pg, scratch, 4096) < 0) {
                if (errno != EFAULT)
                    return -1;
                continue;
            }
            scan_buf(pg, scratch, 4096, 4096, mks, nmk, found);
        }
    }
    return 0;
}

static size_t probe(uint8_t *in, size_t n, uint8_t *out, size_t cap, int parent)
{
    size_t o = 0;
    (void)parent;
    if (n >= 1 && in[0] == 0) {
        const char *path = getenv("PNP_TEST_LAYER_PROBE");
        int fd = open(path ? path : "/etc/hostname", O_RDONLY | O_CLOEXEC);
        o = (size_t)snprintf((char *)out, cap, "read: %s; ", fd >= 0 ? "allowed" : strerror(errno));
        if (fd >= 0)
            close(fd);
        o += (size_t)snprintf((char *)out + o, cap - o, "files open:");
        for (int i = 0; i < 1024 && o < cap - 16; i++)
            if (fcntl(i, F_GETFD) >= 0)
                o += (size_t)snprintf((char *)out + o, cap - o, " %d", i);
        return o;
    }
    struct span sp[256];
    uintptr_t slo, shi, hhi, sbot;
    int ns = list_maps(sp, 256, &slo, &shi, &hhi);
    if (ns < 0 || !slo)
        return (size_t)snprintf((char *)out, cap, "FAILED: the mappings can't be read (PNP_TEST_LAYER_SCAN must be set "
                                "when pnp starts)");
    /* the stack: [stack] and the mappings just below it (locking part of it, as main's lock_stack does, splits it
     * in two), then however far it goes below where the parent's list says it starts */
    for (int again = 1; again;) {
        again = 0;
        for (int i = 0; i < ns; i++)
            if (sp[i].hi == slo && sp[i].lo < slo)
                slo = sp[i].lo, again = 1;
    }
    uint8_t page[1];
    int stop = 0;
    for (sbot = slo; slo - sbot < (64u << 20); sbot -= 4096)
        if (rd(sbot - 4096, page, 1) < 0) {
            stop = errno;
            break;
        }
    if (stop != EFAULT)
        return (size_t)snprintf((char *)out, cap, "FAILED: reading the stack below %#lx: %s", (unsigned long)sbot,
                                strerror(stop));
    volatile uint8_t here = 0;
    if ((uintptr_t)&here < sbot || (uintptr_t)&here >= shi || (uintptr_t)sbrk(0) > (hhi > brk0 ? hhi : brk0))
        return (size_t)snprintf((char *)out, cap, "FAILED: this process's stack or heap is outside the mappings read "
                                "(sp %#lx, stack %#lx-%#lx, heap end %#lx, listed %#lx, at start %#lx)",
                                (unsigned long)(uintptr_t)&here, (unsigned long)sbot, (unsigned long)shi,
                                (unsigned long)(uintptr_t)sbrk(0), (unsigned long)hhi, (unsigned long)brk0);
    if (n >= 1 && in[0] == 2) { /* the dump */
        memcpy(out, "DUMP", 4);
        o = 4;
        for (int i = 0; i <= ns; i++) {
            uintptr_t lo = i < ns ? sp[i].lo : sbot, hi = i < ns ? sp[i].hi : slo;
            if (i < ns && (!sp[i].w || (lo >= slo && lo < shi))) /* the stack: whole, below */
                continue;
            if (i == ns) /* the stack, from as low as it goes */
                hi = shi;
            for (uintptr_t a = lo; a < hi;) { /* in pieces around the probe's own buffers */
                uintptr_t b = a;
                while (b < hi && !excluded(b))
                    b += 4096;
                if (b > a) {
                    if (o + 16 + (b - a) > cap)
                        return (size_t)snprintf((char *)out, cap, "FAILED: more memory than one answer holds");
                    uint64_t aa = a, ll = b - a;
                    memcpy(out + o, &aa, 8), memcpy(out + o + 8, &ll, 8);
                    if (rd(a, out + o + 16, (size_t)ll) < 0)
                        return (size_t)snprintf((char *)out, cap, "FAILED: reading %#lx: %s", (unsigned long)a,
                                                strerror(errno));
                    o += 16 + (size_t)ll;
                }
                while (b < hi && excluded(b))
                    b += 4096;
                a = b;
            }
        }
        return o;
    }
    if (n < 5)
        return (size_t)snprintf((char *)out, cap, "FAILED: bad request");
    size_t nmk = get32(in + 1), rest = n - 5 - MK_LEN * nmk;
    if (nmk > 64 || n < 5 + MK_LEN * nmk || (rest != 0 && rest != 96))
        return (size_t)snprintf((char *)out, cap, "FAILED: bad request");
    const uint8_t *mks = in + 5;
    uint8_t all[MK_LEN * 65];
    int found[65] = {0};
    memcpy(all, mks, MK_LEN * nmk);
    if (rest) { /* the planted marker: its plain bytes held like any input, its masked form scanned for */
        for (int b = 0; b < 32; b++)
            planted[b] = in[n - 96 + b];
        all[MK_LEN * nmk] = 255;
        memset(all + MK_LEN * nmk + 1, 0, 8);
        memcpy(all + MK_LEN * nmk + 9, in + n - 64, 64);
        explicit_bzero(in + n - 96, 32);
    }
    size_t nall = nmk + (rest != 0);
    /* (a) at each marker's own address in the main process */
    for (size_t j = 0; j < nmk; j++) {
        uint64_t addr;
        uint8_t w[32];
        memcpy(&addr, mks + MK_LEN * j + 1, 8);
        if (!addr)
            continue;
        if (rd((uintptr_t)addr, w, 32) < 0) {
            if (errno != EFAULT)
                return (size_t)snprintf((char *)out, cap, "FAILED: reading %#lx: %s", (unsigned long)addr,
                                        strerror(errno));
            continue;
        }
        size_t b = 0;
        while (b < 32 && (uint8_t)(w[b] ^ mks[MK_LEN * j + 41 + b]) == mks[MK_LEN * j + 9 + b])
            b++;
        found[j] |= b == 32;
        explicit_bzero(w, sizeof w);
    }
    /* (b) every readable mapping, and the stack below where the list says it starts */
    uint8_t *scratch = obuf + RL_MAX / 2;
    for (int i = 0; i <= ns; i++) {
        uintptr_t lo = i < ns ? sp[i].lo : sbot, hi = i < ns ? sp[i].hi : slo;
        if (lo < hi && scan_span(lo, hi, all, nall, found, scratch) < 0) {
            int e = errno;
            explicit_bzero(scratch, (64 << 10) + 31);
            return (size_t)snprintf((char *)out, cap, "FAILED: reading %#lx: %s", (unsigned long)lo, strerror(e));
        }
    }
    explicit_bzero(scratch, (64 << 10) + 31);
    for (int b = 0; b < 32; b++)
        planted[b] = 0;
    int any = 0;
    for (size_t j = 0; j < nmk; j++)
        any |= found[j];
    o = (size_t)snprintf((char *)out, cap, any ? "FOUND" : "clean");
    for (size_t j = 0; j < nmk; j++)
        if (found[j])
            o += (size_t)snprintf((char *)out + o, cap - o, " %u", mks[MK_LEN * j]);
    if (rest)
        o += (size_t)snprintf((char *)out + o, cap - o, "; planted: %s", found[nmk] ? "found" : "MISSING");
    return o;
}
#endif

/* ---------------------------------------------------------------- the main process's side */

struct rl_link {
    pid_t pid;          /* the layer's parent */
    int to, from;       /* our ends of its two pipes */
    uint32_t pctr, wctr; /* the last counter sent to the parent, and to the worker */
    int worker;          /* a worker exists: its RL_PACKAGE answer came, its RL_END answer hasn't yet */
};
struct rl_pair {
    struct rl_link l[2];
    int dead;
    struct pnp_rng *rng;
    struct sigaction oldpipe; /* SIGPIPE's handler before rl_boot */
#ifdef PNP_TEST
    uint8_t dmask[2][32], dval[2][8][32]; /* the last package's secrets, masked (each worker's RL_END answer) */
    int dn[2];
#endif
};
static struct rl_pair pair;
static int booted;
#ifdef PNP_TEST
static int npkg; /* packages started, for the dumps' names (PNP_TEST_LAYER_DUMP) */
static int late; /* PNP_TEST_OLD_ORDER: not forked yet, rl_package will */
#endif

/* The pair stops for good: every pipe closed (each layer's parent and worker then exit), both parents waited for.
 * err (if given) says why, from role's exit or from what. -1. */
static int stop_pair(struct rl_pair *p, int role, const char *what, char *err, size_t errlen)
{
    int status[2] = {0, 0};
    for (int r = 0; r < 2; r++) {
        struct rl_link *l = &p->l[r];
        if (l->to >= 0)
            close(l->to);
        if (l->from >= 0)
            close(l->from);
        l->to = l->from = -1, l->worker = 0;
    }
    for (int r = 0; r < 2; r++) {
        struct rl_link *l = &p->l[r];
        while (l->pid > 0 && waitpid(l->pid, &status[r], 0) < 0 && errno == EINTR)
            ;
        l->pid = -1;
    }
    p->dead = 1;
    if (!err)
        return -1;
    int st = status[role];
    if (what)
        snprintf(err, errlen, "the %s layer's process %s; nothing was written: restart pnp", ROLE[role], what);
    else if (WIFSIGNALED(st))
        snprintf(err, errlen, "the %s layer's process stopped (signal %d%s); nothing was written: restart pnp",
                 ROLE[role], WTERMSIG(st), WTERMSIG(st) == SIGSYS ? ": a system call its sandbox refuses" : "");
    else
        snprintf(err, errlen, "the %s layer's process stopped (exit %d); nothing was written: restart pnp", ROLE[role],
                 WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return -1;
}

/* One exchange with role's parent (to_parent) or worker: the frame out, the answer in, run to its end. The answer's
 * status (0 or RL_*, the reason in err), or -1 when the pair has stopped (err says why). */
static int xchg(struct rl_pair *p, int role, int to_parent, int op, const void *in1, size_t len1, const void *in2,
                size_t len2, void *out, size_t outcap, size_t *outlen, char *err, size_t errlen)
{
    struct rl_link *l = &p->l[role];
    uint32_t ctr = to_parent ? ++l->pctr : ++l->wctr;
    uint8_t h[FH];
    if (outlen)
        *outlen = 0;
    if (put_frame(l->to, op, ctr, in1, len1, in2, len2) < 0 || read_all(l->from, h, FH) < 0)
        return stop_pair(p, role, NULL, err, errlen);
    size_t n = get32(h + 1);
    int st = h[0];
    if (get32(h + 5) != ctr)
        return stop_pair(p, role, "answered out of step", err, errlen);
    if (st) {
        char why[512];
        if (n >= sizeof why || read_all(l->from, why, n) < 0)
            return stop_pair(p, role, NULL, err, errlen);
        why[n] = 0;
        if (st == RL_SOURCE) { /* the worker has exited, and its parent with it: no source is used again */
            stop_pair(p, role, NULL, NULL, 0);
            snprintf(err, errlen, "%s; the random sources aren't used again in this run: restart pnp", why);
        } else {
            snprintf(err, errlen, "%s", why);
        }
        return st;
    }
    if (n > outcap) /* a bug, or a layer that isn't doing what it should: never read on its say-so */
        return stop_pair(p, role, "answered with more than was asked for", err, errlen);
    if (n && read_all(l->from, out, n) < 0)
        return stop_pair(p, role, NULL, err, errlen);
    if (outlen)
        *outlen = n;
    return 0;
}

static int stopped(char *err, size_t errlen)
{
    snprintf(err, errlen, booted ? "the layer processes have stopped: restart pnp"
                                 : "the layer processes weren't started (a bug in pnp)");
    return -1;
}

/* the two layer parents: pipes, fork, and each one's main (layer_parent); 0 or -1 with err */
static int fork_pair(struct rl_pair *p, char *err, size_t errlen)
{
    for (int role = 0; role < 2; role++) {
        int a[2], b[2]; /* a: to the layer, b: back */
        if (pipe2(a, O_CLOEXEC) < 0)
            goto fail;
        if (pipe2(b, O_CLOEXEC) < 0) {
            close(a[0]), close(a[1]);
            goto fail;
        }
        fcntl(a[1], F_SETPIPE_SZ, 1 << 20); /* a whole chunk in one go where the system allows it */
        fcntl(b[1], F_SETPIPE_SZ, 1 << 20);
        pid_t pid = fork();
        if (pid < 0) {
            close(a[0]), close(a[1]), close(b[0]), close(b[1]);
            goto fail;
        }
        if (pid == 0)
            layer_parent(role, a[0], b[1], p->rng);
        close(a[0]), close(b[1]);
        p->l[role].pid = pid, p->l[role].to = a[1], p->l[role].from = b[0];
    }
    return 0;
fail:
    snprintf(err, errlen, "can't start the layer processes: %s", strerror(errno));
    stop_pair(p, 0, NULL, NULL, 0);
    return -1;
}

int rl_boot(struct pnp_rng *rng, char *err, size_t errlen)
{
    struct rl_pair *p = &pair;
    if (booted) {
        snprintf(err, errlen, "the layer processes were started already (a bug in pnp)");
        return -1;
    }
    booted = 1;
    memset(p, 0, sizeof *p);
    p->rng = rng;
    for (int i = 0; i < 2; i++) {
        p->l[i].pid = -1, p->l[i].to = p->l[i].from = -1;
        p->l[i].pctr = p->l[i].wctr = ctr_start() - 1u;
    }
    /* a layer process that has stopped makes our writes fail with EPIPE rather than kill pnp, until rl_shutdown */
    struct sigaction ign;
    memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &ign, &p->oldpipe);
#ifdef PNP_TEST
    /* test hook: forked at the first package instead (rl_package), where 0.1.1-alpha.15 forked, after the keys
     * were read, to show the memory checks fail then */
    if (getenv("PNP_TEST_OLD_ORDER")) {
        late = 1;
        return 0;
    }
#endif
    return fork_pair(p, err, errlen);
}

struct rl_pair *rl_get(void) { return booted == 1 && !pair.dead ? &pair : NULL; }

int rl_has_rng(const struct rl_pair *p) { return p && p->rng; }

void rl_shutdown(void)
{
    struct rl_pair *p = &pair;
    if (booted != 1)
        return;
    for (int role = 0; role < 2 && !p->dead; role++) /* gone already, or can't be told: closing its pipe ends it */
        put_frame(p->l[role].to, RL_QUIT, ++p->l[role].pctr, NULL, 0, NULL, 0);
    if (!p->dead)
        stop_pair(p, 0, NULL, NULL, 0);
    sigaction(SIGPIPE, &p->oldpipe, NULL);
    booted = 2; /* not started again */
}

int rl_package(struct rl_pair *p, char *err, size_t errlen)
{
    if (!p || p->dead)
        return stopped(err, errlen);
#ifdef PNP_TEST
    if (late) { /* the test hook in rl_boot */
        late = 0;
        if (fork_pair(p, err, errlen) < 0)
            return -1;
    }
#endif
#ifdef PNP_TEST
    if (getenv("PNP_TEST_LAYER_SCAN")) /* between packages: no parent holds the last package's secrets, or a marker */
        rl_scan(p, NULL);
#endif
    for (int role = 0; role < 2; role++) {
        int st = xchg(p, role, 1, RL_PACKAGE, NULL, 0, NULL, 0, NULL, 0, NULL, err, errlen);
        if (st == RL_NOFORK)
            return -1;
        if (st)
            return st < 0 ? -1 : stop_pair(p, role, "answered a new package out of step", err, errlen);
        p->l[role].worker = 1;
        p->l[role].wctr = ctr_start() - 1u;
    }
    for (int role = 0; role < 2; role++) { /* a guard: whatever the worker holds, it holds nothing now */
        int st = xchg(p, role, 0, RL_RESET, NULL, 0, NULL, 0, NULL, 0, NULL, err, errlen);
        if (st)
            return st < 0 ? -1 : stop_pair(p, role, "refused a reset", err, errlen);
    }
#ifdef PNP_TEST
    npkg++;
    if (getenv("PNP_TEST_LAYER_DUMP")) /* each worker before it has read any of the package */
        rl_dump(p, 0, getenv("PNP_TEST_LAYER_DUMP"), npkg);
#endif
    return 0;
}

void rl_end(struct rl_pair *p)
{
    char err[256];
    for (int role = 0; p && !p->dead && role < 2; role++) {
        struct rl_link *l = &p->l[role];
        if (!l->worker) /* never started (its fork failed), or ended */
            continue;
#ifdef PNP_TEST
        uint8_t ans[33 + 8 * 32 + 4096];
        size_t n = 0;
        int st = xchg(p, role, 0, RL_END, NULL, 0, NULL, 0, ans, sizeof ans - 1, &n, err, sizeof err);
#else
        int st = xchg(p, role, 0, RL_END, NULL, 0, NULL, 0, NULL, 0, NULL, err, sizeof err);
#endif
        if (st) {
            if (!p->dead)
                stop_pair(p, role, "didn't end its package properly", err, sizeof err);
            return;
        }
        l->worker = 0;
#ifdef PNP_TEST
        if (n >= 33 && ans[32] <= 8 && n >= 33 + 32 * (size_t)ans[32]) {
            size_t k = ans[32];
            memcpy(p->dmask[role], ans, 32);
            memcpy(p->dval[role], ans + 33, 32 * k);
            p->dn[role] = (int)k;
            ans[n] = 0;
            if (n > 33 + 32 * k) /* the worker's own scan after its wipe */
                fprintf(stderr, "layer %s worker scan (after its wipe): %s\n", ROLE[role], ans + 33 + 32 * k);
        }
#endif
    }
#ifdef PNP_TEST
    if (p && !p->dead && getenv("PNP_TEST_LAYER_DUMP")) /* each parent, between packages */
        rl_dump(p, 1, getenv("PNP_TEST_LAYER_DUMP"), npkg);
#endif
}

int rl_call(struct rl_pair *p, int role, int op, const void *in1, size_t len1, const void *in2, size_t len2,
            void *out, size_t outcap, size_t *outlen, char *err, size_t errlen)
{
    if (outlen)
        *outlen = 0;
    if (!p || p->dead)
        return stopped(err, errlen);
    if (!p->l[role].worker) {
        snprintf(err, errlen, "no package started in the %s layer (a bug in pnp)", ROLE[role]);
        return -1;
    }
    return xchg(p, role, 0, op, in1, len1, in2, len2, out, outcap, outlen, err, errlen);
}

/* ---------------------------------------------------------------- test builds: main's side of the probes */

#ifdef PNP_TEST
static const char *const MK_NAME[RL_MK_N] = {"FrodoKEM key", "ML-KEM key", "McEliece key", "X25519 key", "bundle key",
                                             "identity"};
static uint8_t mk_val[RL_MK_N][32];
static uint64_t mk_addr[RL_MK_N];
static int mk_set[RL_MK_N];

void rl_test_mark(int id, void *tail)
{
    if (!getenv("PNP_TEST_LAYER_SCAN") || id < 0 || id >= RL_MK_N || getrandom(mk_val[id], 32, 0) != 32)
        return;
    memcpy(tail, mk_val[id], 32);
    mk_addr[id] = (uint64_t)(uintptr_t)tail, mk_set[id] = 1;
}

/* one masked entry: id, address, value XOR mask, mask */
static size_t mk_put(uint8_t *q, int id, uint64_t addr, const uint8_t v[32], const uint8_t *vmask)
{
    uint8_t mask[32];
    if (getrandom(mask, 32, 0) != 32)
        memset(mask, 0x5a, 32);
    q[0] = (uint8_t)id;
    memcpy(q + 1, &addr, 8);
    for (int b = 0; b < 32; b++) /* vmask: v is already masked with it (a worker's secrets): mask it again */
        q[9 + b] = v[b] ^ mask[b], q[41 + b] = mask[b] ^ (vmask ? vmask[b] : 0);
    return MK_LEN;
}

/* the answer, ids as names */
static void say_scan(const char *who, int role, const char *where, char *ans)
{
    fprintf(stderr, "layer %s %s scan (%s): ", ROLE[role], who, where);
    char *f = strstr(ans, "FOUND");
    if (!f) {
        fprintf(stderr, "%s\n", ans);
        return;
    }
    fprintf(stderr, "FOUND");
    for (char *t = f + 5; *t == ' ';) {
        long id = strtol(t + 1, &t, 10);
        fprintf(stderr, " [%s]", id >= 0 && id < RL_MK_N ? MK_NAME[id]
                                 : id >= 200             ? "outer secret of the last package"
                                                         : "inner secret of the last package");
    }
    fprintf(stderr, "%s\n", strchr(f, ';') ? strchr(f, ';') : "");
}

void rl_scan(struct rl_pair *p, const char *where)
{
    for (int role = 0; p && !p->dead && role < 2; role++) {
        int parent = where == NULL;
        if (!parent && !p->l[role].worker)
            continue;
        uint8_t req[5 + MK_LEN * 32 + 96], pl[32];
        size_t m = 5, cnt = 0;
        req[0] = 1;
        for (int id = 0; id < RL_MK_N; id++) {
            /* a worker may hold its own layer's two keys (they come over its pipe; their markers sit only in main's
             * tails, so a key that came that way never brings one), never the other layer's, the bundle key or
             * the identity; a parent, nothing of any package */
            int mine = role == RL_INNER ? id == RL_MK_FRODO || id == RL_MK_MLKEM
                                        : id == RL_MK_MCE || id == RL_MK_X25519;
            if (mk_set[id] && (parent || !mine))
                m += mk_put(req + m, id, mk_addr[id], mk_val[id], NULL), cnt++;
        }
        for (int r = 0; r < 2; r++) /* the last package's secrets, both layers' */
            for (int j = 0; j < p->dn[r]; j++)
                m += mk_put(req + m, 100 * (r + 1) + j, 0, p->dval[r][j], p->dmask[r]), cnt++;
        put32(req + 1, (uint32_t)cnt);
        uint8_t pmask[32];
        if (getrandom(pl, 32, 0) == 32 && getrandom(pmask, 32, 0) == 32) { /* the planted one: must be found */
            memcpy(req + m, pl, 32);
            for (int b = 0; b < 32; b++)
                req[m + 32 + b] = pl[b] ^ pmask[b], req[m + 64 + b] = pmask[b];
            m += 96;
        }
        explicit_bzero(pl, sizeof pl);
        char ans[1024], err[256];
        size_t n = 0;
        int st = xchg(p, role, parent, RL_PROBE, req, m, NULL, 0, ans, sizeof ans - 1, &n, err, sizeof err);
        explicit_bzero(req, sizeof req);
        ans[st ? 0 : n] = 0;
        say_scan(parent ? "parent" : "worker", role, parent ? "between packages" : where, st ? err : ans);
    }
}

void rl_probe(struct rl_pair *p)
{
    if (!getenv("PNP_TEST_LAYER_PROBE"))
        return;
    for (int role = 0; p && !p->dead && role < 2; role++) {
        char out[2048], e[256];
        size_t n = 0;
        uint8_t kind = 0;
        if (xchg(p, role, 0, RL_PROBE, &kind, 1, NULL, 0, out, sizeof out - 1, &n, e, sizeof e) != 0)
            snprintf(out, sizeof out, "%s", e), n = strlen(out);
        out[n] = 0;
        fprintf(stderr, "layer %s probe: %s\n", ROLE[role], out);
    }
}

void rl_dump(struct rl_pair *p, int parent, const char *dir, int i)
{
    uint8_t *out = malloc(RL_MAX);
    for (int role = 0; out && p && !p->dead && role < 2; role++) {
        char path[4096], e[256];
        size_t n = 0;
        uint8_t kind = 2;
        snprintf(path, sizeof path, "%s/%s-%s-%d.dump", dir, parent ? "parent" : "worker", ROLE[role], i);
        int st = xchg(p, role, parent, RL_PROBE, &kind, 1, NULL, 0, out, RL_MAX, &n, e, sizeof e);
        FILE *f = fopen(path, "wb");
        if (st || n < 4 || memcmp(out, "DUMP", 4)) {
            fprintf(stderr, "layer %s %s dump: %.*s\n", ROLE[role], parent ? "parent" : "worker",
                    st ? (int)strlen(e) : (int)n, st ? e : (char *)out);
        } else if (f) {
            fwrite(out + 4, 1, n - 4, f);
        }
        if (f)
            fclose(f);
    }
    free(out);
}
#endif
