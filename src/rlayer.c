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
 * Each layer runs in a child process (rl_start), so a bug in one layer's code, or in the main process's parsing of
 * what it reads, can't read the other layer's key out of memory: the key never exists outside its own process.
 * The children talk to the main process over two pipes each (the early seccomp filter refuses every socket call,
 * socketpair included), with every other file closed, and their own filter (pnp_sandbox_layer). */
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
};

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
                return RL_FAIL;
#ifdef PNP_XCHECK
            xc_rec_add(&rec, rnd, PNP_FRODO_ENCAPS_RND);
#endif
            pnp_frodo_encaps(out, L->ss[0], in, rnd);
            if (pnp_rng_fill(L->rng, rnd, PNP_MLKEM_ENCAPS_RND, err, errlen) < 0)
                return RL_FAIL;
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
                return RL_FAIL;
            uint8_t esk[PNP_X25519_LEN];
            if (pnp_rng_fill(L->rng, esk, sizeof esk, err, errlen) < 0)
                return RL_FAIL;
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
    if (!L->keyed && op != RL_QUIT)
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

/* all of n bytes; -1 on an error (EINTR only when pnp is being stopped) */
static int write_all(int fd, const void *b, size_t n)
{
    const uint8_t *p = b;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR && !pnp_stop)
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
        if (r < 0 && errno == EINTR && !pnp_stop)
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

/* ---------------------------------------------------------------- the layer process */

#ifdef PNP_TEST
/* test hook PNP_TEST_LAYER_PROBE=PATH: what this process can still reach, as text */
static size_t probe(char *out, size_t cap)
{
    const char *path = getenv("PNP_TEST_LAYER_PROBE");
    int fd = open(path ? path : "/etc/hostname", O_RDONLY | O_CLOEXEC);
    size_t n = (size_t)snprintf(out, cap, "read: %s; ", fd >= 0 ? "allowed" : strerror(errno));
    if (fd >= 0)
        close(fd);
    n += (size_t)snprintf(out + n, cap - n, "files open:");
    for (int i = 0; i < 1024 && n < cap - 16; i++)
        if (fcntl(i, F_GETFD) >= 0)
            n += (size_t)snprintf(out + n, cap - n, " %d", i);
    return n;
}
#endif

static __attribute__((noreturn)) void layer_main(int role, int in, int out, struct pnp_rng *rng)
{
    /* Ctrl-C reaches the whole process group: the main process stops the run, and this one then sees its pipe
     * end; a write to a pipe whose reader is gone gives EPIPE, not a signal */
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    prctl(PR_SET_NAME, role == RL_INNER ? "pnp inner" : "pnp outer", 0, 0, 0);
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    /* every file closed but the two pipes and (encrypting) the random sources: nothing else to read or leak to,
     * the other layer's pipes among them */
    int keep[2 + PNP_MAX_SOURCES], nk = 0;
    keep[nk++] = in, keep[nk++] = out;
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
    /* the keys and buffers: out of swap where the limit allows, out of core dumps (pnp is non-dumpable anyway) */
    size_t len = sizeof(struct layer) + 2 * RL_MAX;
    uint8_t *mem = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        _exit(1);
    madvise(mem, len, MADV_DONTDUMP);
    mlock(mem, sizeof(struct layer));
    struct layer *L = (struct layer *)mem;
    uint8_t *ibuf = mem + sizeof *L, *obuf = ibuf + RL_MAX;
    L->role = role, L->rng = rng;
#ifdef PNP_XCHECK
    xc_layer_init(&L->xc);
#endif
    pnp_sandbox_layer();
#ifdef PNP_TEST
    const char *crash = getenv("PNP_TEST_LAYER_CRASH"); /* "inner:N" / "outer:N": stop at the Nth operation */
    long crash_at = crash && !strncmp(crash, ROLE[role], 5) && crash[5] == ':' ? strtol(crash + 6, NULL, 10) : 0;
    long ops = 0;
#endif
    char err[512];
    for (;;) {
        uint8_t h[5];
        int r = read_all(in, h, 5);
        if (r < 0)
            break;
        size_t n = get32(h + 1), olen = 0;
        int op = h[0], st;
        if (n > RL_MAX || read_all(in, ibuf, n) < 0)
            break;
        if (op == RL_QUIT)
            break;
#ifdef PNP_TEST
        if (crash_at && ++ops == crash_at)
            _exit(9);
        if (op == RL_PROBE) {
            olen = probe((char *)obuf, RL_MAX);
            st = 0;
        } else
#endif
        {
            err[0] = 0;
            st = layer_op(L, op, ibuf, n, obuf, &olen, err, sizeof err);
        }
        if (st) { /* the reason instead of output */
            olen = strlen(err);
            memcpy(obuf, err, olen);
        }
        h[0] = (uint8_t)st;
        put32(h + 1, (uint32_t)olen);
        if (write_all(out, h, 5) < 0 || write_all(out, obuf, olen) < 0)
            break;
        explicit_bzero(ibuf, n);
        explicit_bzero(obuf, olen);
    }
    explicit_bzero(mem, len);
    _exit(0);
}

/* ---------------------------------------------------------------- the main process's side */

int rl_start(struct rl_pair *p, struct pnp_rng *rng, char *err, size_t errlen)
{
    memset(p, 0, sizeof *p);
    for (int i = 0; i < 2; i++)
        p->l[i].pid = -1, p->l[i].to = p->l[i].from = -1;
    /* a layer process that has stopped makes our writes fail with EPIPE rather than kill pnp (until rl_stop) */
    struct sigaction ign;
    memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &ign, &p->oldpipe);
    p->pipe_set = 1;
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
            layer_main(role, a[0], b[1], rng);
        close(a[0]), close(b[1]);
        p->l[role] = (struct rl_link){pid, a[1], b[0]};
    }
    p->started = 1;
    return 0;
fail:
    snprintf(err, errlen, "can't start the layer processes: %s", strerror(errno));
    rl_stop(p);
    return -1;
}

/* why a layer process went away */
static int gone(struct rl_pair *p, int role, char *err, size_t errlen)
{
    struct rl_link *l = &p->l[role];
    int status = 0;
    if (pnp_stop) {
        snprintf(err, errlen, "interrupted");
        return -1;
    }
    if (l->pid > 0) {
        close(l->to), close(l->from);
        l->to = l->from = -1;
        while (waitpid(l->pid, &status, 0) < 0 && errno == EINTR)
            ;
        l->pid = -1;
    }
    if (WIFSIGNALED(status))
        snprintf(err, errlen, "the %s layer's process stopped (signal %d%s); nothing was written", ROLE[role],
                 WTERMSIG(status), WTERMSIG(status) == SIGSYS ? ": a system call its sandbox refuses" : "");
    else
        snprintf(err, errlen, "the %s layer's process stopped (exit %d); nothing was written", ROLE[role],
                 WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return -1;
}

int rl_call(struct rl_pair *p, int role, int op, const void *in1, size_t len1, const void *in2, size_t len2,
            void *out, size_t outcap, size_t *outlen, char *err, size_t errlen)
{
    struct rl_link *l = &p->l[role];
    uint8_t h[5];
    if (outlen)
        *outlen = 0;
    if (l->pid <= 0)
        return gone(p, role, err, errlen);
    h[0] = (uint8_t)op;
    put32(h + 1, (uint32_t)(len1 + len2));
    if (write_all(l->to, h, 5) < 0 || (len1 && write_all(l->to, in1, len1) < 0) ||
        (len2 && write_all(l->to, in2, len2) < 0) || read_all(l->from, h, 5) < 0)
        return gone(p, role, err, errlen);
    size_t n = get32(h + 1);
    int st = h[0];
    if (st) {
        char why[512];
        if (n >= sizeof why || read_all(l->from, why, n) < 0)
            return gone(p, role, err, errlen);
        why[n] = 0;
        snprintf(err, errlen, "%s", why);
        return st;
    }
    if (n > outcap) {
        snprintf(err, errlen, "the %s layer's process answered with too much", ROLE[role]);
        return -1;
    }
    if (n && read_all(l->from, out, n) < 0)
        return gone(p, role, err, errlen);
    if (outlen)
        *outlen = n;
    return 0;
}

void rl_stop(struct rl_pair *p)
{
    for (int role = 0; role < 2; role++) {
        struct rl_link *l = &p->l[role];
        if (l->pid <= 0)
            continue;
        uint8_t h[5] = {RL_QUIT, 0, 0, 0, 0};
        if (write_all(l->to, h, 5) < 0) /* gone already, or can't be told: closing its pipe ends it too */
            errno = 0;
        close(l->to), close(l->from);
        while (waitpid(l->pid, NULL, 0) < 0 && errno == EINTR)
            ;
        l->pid = -1, l->to = l->from = -1;
    }
    if (p->pipe_set)
        sigaction(SIGPIPE, &p->oldpipe, NULL);
    p->pipe_set = 0;
    p->started = 0;
}
