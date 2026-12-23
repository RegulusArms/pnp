/* PNP Remote: identities, bundles and packages (remote.h). Computationally secure only.
 *
 * The combiner, the sealed header and the composite signatures are described at their code and in
 * docs/remote-format.md. Remote v1 (retired in 0.1.1-alpha.13) and v2 (retired in 0.1.1-alpha.17): rm_retired
 * recognises their files, to refuse them with a reason; their layouts are kept in docs/old/. */
#define _GNU_SOURCE
#include "remote.h"
#include "rlayer.h"
#ifdef PNP_XCHECK
#include "xcheck.h"
#endif

#include "chacha20.h"
#include "fileio.h"
#include "group.h"
#include "keccak.h"
#include "mac.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

extern volatile sig_atomic_t pnp_stop;

#define CHUNK ((size_t)1 << 20)
static const char CTX_BUNDLE[] = "PNP Remote bundle v3";
static const char CTX_DROP_BUNDLE[] = "PNP Remote drop bundle v3";
static const char CTX_PKG[] = "PNP Remote package v3";

static void put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}
static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}
static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = v << 8 | p[i];
    return v;
}

/* "WHAT PATH: the system's reason" (or "WHAT: reason" without a path) into err; -1 */
static int fail(char *err, size_t errlen, const char *what, const char *path)
{
    int e = errno;
    if (path && *path)
        snprintf(err, errlen, "%s %s: %s", what, path, strerror(e));
    else
        snprintf(err, errlen, "%s: %s", what, strerror(e));
    return -1;
}

/* reads exactly n bytes at off; -1 on an error or a short file */
static int pread_full(int fd, void *buf, size_t n, uint64_t off)
{
    uint8_t *p = buf;
    while (n) {
        ssize_t r = pread(fd, p, n, (off_t)off);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            if (r == 0)
                errno = EIO;
            return -1;
        }
        p += r, n -= (size_t)r, off += (uint64_t)r;
    }
    return 0;
}

/* SHA3-512, incrementally (FIPS 202: rate 72, domain 0x06) */
static void sha3_512_init(struct pnp_keccak *s) { pnp_keccak_init(s, PNP_SHA3_512_RATE, 0x06); }

/* every retired magic: Remote v1's (docs/old/remote-v1-format.md) and the v2 upgrade statement, which carried a v1
 * identity; Remote v2's (docs/old/remote-v2-format.md) */
static const struct {
    char magic[RM_MAGIC_LEN + 1];
    const char *what;
    int v;
} RETIRED[] = {
    {"PNPIK001", "a Remote v1 public identity", 1},  {"PNPIS001", "a Remote v1 private identity", 1},
    {"PNPIP001", "a Remote v1 private identity", 1}, {"PNPRB001", "a Remote v1 key bundle", 1},
    {"PNPRS001", "a Remote v1 private bundle", 1},   {"PNPRP001", "a Remote v1 private bundle", 1},
    {"PNPRD001", "a Remote v1 drop bundle", 1},      {"PNPRK001", "a Remote v1 private drop bundle", 1},
    {"PNPRL001", "a Remote v1 private drop bundle", 1}, {"PNPRC001", "a Remote v1 package", 1},
    {"PNPRC002", "a Remote v1 package", 1},          {"PNPRA001", "a Remote v1 drop package", 1},
    {"PNPRA002", "a Remote v1 drop package", 1},     {"PNPRG001", "a Remote v1 signature", 1},
    {"PNPIU002", "an identity upgrade statement (from a Remote v1 identity)", 1},
    {"PNPIK002", "a Remote v2 public identity", 2},  {"PNPIS002", "a Remote v2 private identity", 2},
    {"PNPIP002", "a Remote v2 private identity", 2}, {"PNPRB002", "a Remote v2 key bundle", 2},
    {"PNPRS002", "a Remote v2 private bundle", 2},   {"PNPRP002", "a Remote v2 private bundle", 2},
    {"PNPRD002", "a Remote v2 drop bundle", 2},      {"PNPRK002", "a Remote v2 private drop bundle", 2},
    {"PNPRL002", "a Remote v2 private drop bundle", 2}, {"PNPRE002", "a Remote v2 package", 2},
    {"PNPRG002", "a Remote v2 signature", 2},
};

const char *rm_retired(const void *b, size_t n, const char **note)
{
    for (size_t i = 0; n >= RM_MAGIC_LEN && i < sizeof RETIRED / sizeof RETIRED[0]; i++)
        if (!memcmp(b, RETIRED[i].magic, RM_MAGIC_LEN)) {
            *note = RETIRED[i].v == 1 ? RM_RETIRED_V1 : RM_RETIRED_V2;
            return RETIRED[i].what;
        }
    *note = NULL;
    return NULL;
}

void rm_fp_str(const uint8_t fp[RM_FP_LEN], char out[RM_FP_STR])
{
    char *p = out;
    for (int i = 0; i < RM_FP_LEN; i += 2)
        p += sprintf(p, "%s%02x%02x", i ? " " : "", fp[i], fp[i + 1]);
}

void rm_fingerprint(const struct rm_pub *k, uint8_t fp[RM_FP_LEN])
{
    static const char dom[] = "PNP identity v3";
    uint8_t keys[RM_PUB_LEN], h512[64];
    rm_pub_put(keys, k);
    struct pnp_keccak s;
    struct pnp_sha512 h;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, dom, sizeof dom - 1);
    pnp_keccak_absorb(&s, keys, sizeof keys);
    pnp_keccak_squeeze(&s, fp, RM_FP_LEN / 2);
    pnp_keccak_wipe(&s);
    pnp_sha512_init(&h);
    pnp_sha512_update(&h, dom, sizeof dom - 1);
    pnp_sha512_update(&h, keys, sizeof keys);
    pnp_sha512_final(&h, h512);
    memcpy(fp + RM_FP_LEN / 2, h512, RM_FP_LEN / 2);
}

void rm_id_fp(const struct rm_id *id, uint8_t fp[RM_FP_LEN]) { rm_fingerprint(&id->pub, fp); }

void rm_pub_put(uint8_t b[RM_PUB_LEN], const struct rm_pub *k)
{
    memcpy(b, k->slh, PNP_SLH_PK);
    memcpy(b + PNP_SLH_PK, k->ec, PNP_P384_PK);
    memcpy(b + PNP_SLH_PK + PNP_P384_PK, k->ml, PNP_MLDSA_PK);
}

int rm_pub_get(struct rm_pub *k, const uint8_t b[RM_PUB_LEN])
{
    memcpy(k->slh, b, PNP_SLH_PK);
    memcpy(k->ec, b + PNP_SLH_PK, PNP_P384_PK);
    memcpy(k->ml, b + PNP_SLH_PK + PNP_P384_PK, PNP_MLDSA_PK);
    return pnp_p384_pk_ok(k->ec) ? 0 : -1;
}

/* ---- identities ---- */

int rm_name_printable(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        uint32_t c;
        int n;
        if (p[0] < 0x80)
            c = p[0], n = 1;
        else if ((p[0] & 0xe0) == 0xc0)
            c = p[0] & 0x1fu, n = 2;
        else if ((p[0] & 0xf0) == 0xe0)
            c = p[0] & 0x0fu, n = 3;
        else if ((p[0] & 0xf8) == 0xf0)
            c = p[0] & 0x07u, n = 4;
        else
            return 0;
        for (int i = 1; i < n; i++) {
            if ((p[i] & 0xc0) != 0x80) /* also stops at the NUL */
                return 0;
            c = c << 6 | (p[i] & 0x3fu);
        }
        static const uint32_t least[5] = {0, 0, 0x80, 0x800, 0x10000}; /* overlong forms are refused */
        if (c < least[n] || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff) || c < 0x20 || (c >= 0x7f && c < 0xa0))
            return 0;
        p += n;
    }
    return 1;
}

const char *rm_shown(const char *label, char out[RM_SHOWN])
{
    snprintf(out, RM_SHOWN, "%s", label);
    for (unsigned char *p = (unsigned char *)out; *p; p++) /* as pnp_clean (main.c), which the fuzzers don't link */
        if (*p < 0x20 || *p == 0x7f)
            *p = '?';
        else if (p[0] == 0xc2 && p[1] >= 0x80 && p[1] < 0xa0)
            p[0] = '?', p[1] = '?';
    return out;
}

int rm_id_new(struct rm_id *id, const char *label, struct pnp_rng *rng, char *err, size_t errlen)
{
    size_t ll = strlen(label);
    if (ll == 0 || ll > RM_LABEL_MAX) {
        snprintf(err, errlen, "a name of 1 to %d bytes is needed", RM_LABEL_MAX);
        return -1;
    }
    if (!rm_name_printable(label)) {
        snprintf(err, errlen, "a name can't hold control characters (or bytes that aren't UTF-8 text)");
        return -1;
    }
    memset(id, 0, sizeof *id);
    memcpy(id->label, label, ll);
    id->created = grp_today(0);
    /* three key pairs, each from its own bytes of the random sources, never derived from one another */
    uint8_t seeds[3 * PNP_SLH_N];
    if (pnp_rng_fill(rng, seeds, sizeof seeds, err, errlen) < 0)
        return -1;
    pnp_slh_keygen(id->pub.slh, id->slh_sk, seeds);
    do { /* P-384: a scalar in [1, n - 1], drawn again otherwise (no reduction bias) */
        if (pnp_rng_fill(rng, id->ec_sk, PNP_P384_SK, err, errlen) < 0)
            goto fail;
    } while (!pnp_p384_sk_ok(id->ec_sk));
    if (pnp_p384_pub(id->pub.ec, id->ec_sk) < 0 || pnp_rng_fill(rng, id->ml_seed, PNP_MLDSA_SEED, err, errlen) < 0)
        goto fail;
    pnp_mldsa_pub(id->pub.ml, id->ml_seed);
#ifdef PNP_XCHECK
    xc_identity(seeds, id->pub.slh, id->ec_sk, id->pub.ec, id->ml_seed, id->pub.ml);
#endif
    explicit_bzero(seeds, sizeof seeds);
    id->has_sk = 1;
    return 0;
fail:
    explicit_bzero(seeds, sizeof seeds);
    explicit_bzero(id, sizeof *id);
    return -1;
}

/* the part of an identity file after its magic: created, label length, label, then key (klen bytes) */
static void id_meta(uint8_t *p, const struct rm_id *id)
{
    memset(p, 0, 4 + 1 + RM_LABEL_MAX);
    put32(p, (uint32_t)id->created);
    size_t ll = strlen(id->label);
    p[4] = (uint8_t)ll;
    memcpy(p + 5, id->label, ll);
}

static int write_file(const char *path, const uint8_t *buf, size_t n, mode_t mode, int force, char *err,
                      size_t errlen)
{
    struct pnp_out o;
    if (pnp_out_open(&o, path, mode, err, errlen) < 0)
        return -1;
    if (pnp_write_all(o.fd, buf, n) < 0) {
        fail(err, errlen, "can't write", path);
        pnp_out_discard(&o);
        return -1;
    }
    if (pnp_out_commit(&o, force, err, errlen) < 0) {
        pnp_out_discard(&o);
        return -1;
    }
    pnp_out_discard(&o);
    return 0;
}

void rm_id_pub_bytes(const struct rm_id *id, uint8_t buf[RM_ID_PUB_LEN])
{
    memcpy(buf, RM_MAGIC_ID_PUB, RM_MAGIC_LEN);
    id_meta(buf + RM_MAGIC_LEN, id);
    rm_pub_put(buf + RM_ID_META, &id->pub);
}

int rm_id_write_pub(const struct rm_id *id, const char *path, int force, char *err, size_t errlen)
{
    uint8_t buf[RM_ID_PUB_LEN];
    rm_id_pub_bytes(id, buf);
    return write_file(path, buf, sizeof buf, 0644, force, err, errlen);
}

int rm_id_write_priv(const struct rm_id *id, const char *path, const struct pnp_protect *pp, const uint8_t *key,
                     int force, char *err, size_t errlen)
{
    uint8_t buf[RM_ID_PRIV_P_LEN];
    size_t off = RM_MAGIC_LEN, n;
    memcpy(buf, pp ? RM_MAGIC_ID_PRIV_P : RM_MAGIC_ID_PRIV, RM_MAGIC_LEN);
    if (pp) {
        pnp_protect_encode(pp, buf + off);
        off += PNP_PROTECT_LEN;
    }
    id_meta(buf + off, id);
    uint8_t *k = buf + off + RM_ID_META - RM_MAGIC_LEN;
    memcpy(k, id->slh_sk, PNP_SLH_SK);
    memcpy(k + PNP_SLH_SK, id->ec_sk, PNP_P384_SK);
    memcpy(k + PNP_SLH_SK + PNP_P384_SK, id->ml_seed, PNP_MLDSA_SEED);
    n = off + RM_ID_PRIV_LEN - RM_MAGIC_LEN;
    if (pp) {
        struct pnp_chacha20 c;
        pnp_protect_stream(&c, key, 0);
        pnp_chacha20_xor(&c, buf + off, n - off);
        explicit_bzero(&c, sizeof c);
    }
    int r = write_file(path, buf, n, 0600, force, err, errlen);
    explicit_bzero(buf, sizeof buf);
    return r;
}

/* the part of an identity after its magic (and protection block), already decrypted: created, name, keys (a
 * private identity's when priv) */
static int id_fill(struct rm_id *id, const uint8_t *m, int priv, const char *path, char *err, size_t errlen)
{
    id->created = (int32_t)get32(m);
    /* a NUL inside the name would make the name shown (and matched) shorter than the one stored, even empty */
    if (m[4] == 0 || m[4] > RM_LABEL_MAX || memchr(m + 5, 0, m[4])) {
        snprintf(err, errlen, "%s: damaged identity (name length)", path);
        return -1;
    }
    memcpy(id->label, m + 5, m[4]);
    const uint8_t *k = m + 5 + RM_LABEL_MAX;
    if (priv) { /* the public keys recomputed: SLH-DSA's is part of its private key, P-384's is sk x G, ML-DSA's
                 * comes from the seed */
        memcpy(id->slh_sk, k, PNP_SLH_SK);
        memcpy(id->pub.slh, k + 2 * PNP_SLH_N, PNP_SLH_PK); /* SK.seed || SK.prf || PK.seed || PK.root */
        memcpy(id->ec_sk, k + PNP_SLH_SK, PNP_P384_SK);
        memcpy(id->ml_seed, k + PNP_SLH_SK + PNP_P384_SK, PNP_MLDSA_SEED);
        if (pnp_p384_pub(id->pub.ec, id->ec_sk) < 0) {
            snprintf(err, errlen, "%s: damaged identity (its P-384 key)", path);
            explicit_bzero(id, sizeof *id);
            return -1;
        }
        pnp_mldsa_pub(id->pub.ml, id->ml_seed);
        id->has_sk = 1;
    } else if (rm_pub_get(&id->pub, k) < 0) {
        snprintf(err, errlen, "%s: damaged identity (its P-384 key isn't a point on the curve)", path);
        return -1;
    }
    return 0;
}

int rm_id_read(struct rm_id *id, const char *path, rm_unlock_fn unlock, char *err, size_t errlen)
{
    uint8_t buf[RM_ID_PUB_LEN + 1]; /* the longest identity file, and one byte to see a longer one */
    memset(id, 0, sizeof *id);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "can't open", path);
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    if (n < RM_MAGIC_LEN) {
        snprintf(err, errlen, "%s isn't a pnp identity", path);
        return -1;
    }
    size_t off = RM_MAGIC_LEN;
    int priv, locked = 0;
    const char *note, *old = rm_retired(buf, (size_t)n, &note);
    if (!memcmp(buf, RM_MAGIC_ID_PUB, RM_MAGIC_LEN) && n == RM_ID_PUB_LEN)
        priv = 0;
    else if (!memcmp(buf, RM_MAGIC_ID_PRIV, RM_MAGIC_LEN) && n == RM_ID_PRIV_LEN)
        priv = 1;
    else if (!memcmp(buf, RM_MAGIC_ID_PRIV_P, RM_MAGIC_LEN) && n == RM_ID_PRIV_P_LEN)
        priv = 1, locked = 1;
    else {
        if (old)
            snprintf(err, errlen, "%s is %s, refused: %s", path, old, note);
        else
            snprintf(err, errlen, "%s isn't a pnp identity (or is from a newer pnp)", path);
        explicit_bzero(buf, sizeof buf);
        return -1;
    }
    if (locked) {
        struct pnp_protect pp;
        uint8_t key[32];
        if (pnp_protect_decode(&pp, buf + off) < 0) {
            snprintf(err, errlen, "%s: its passphrase settings are damaged or out of bounds", path);
            return -1;
        }
        if (!unlock || unlock(&pp, key, err, errlen) < 0) {
            if (!unlock)
                snprintf(err, errlen, "%s is protected with a passphrase", path);
            explicit_bzero(buf, sizeof buf);
            return -1;
        }
        off += PNP_PROTECT_LEN;
        struct pnp_chacha20 c;
        pnp_protect_stream(&c, key, 0);
        pnp_chacha20_xor(&c, buf + off, (size_t)n - off);
        explicit_bzero(&c, sizeof c);
        explicit_bzero(key, sizeof key);
    }
    int r = id_fill(id, buf + off, priv, path, err, errlen);
    explicit_bzero(buf, sizeof buf);
    return r;
}

int rm_id_parse_pub(const uint8_t *buf, size_t n, struct rm_id *id, const char *what, char *err, size_t errlen)
{
    memset(id, 0, sizeof *id);
    if (n != RM_ID_PUB_LEN || memcmp(buf, RM_MAGIC_ID_PUB, RM_MAGIC_LEN)) {
        const char *note, *old = rm_retired(buf, n, &note);
        if (old)
            snprintf(err, errlen, "%s is %s, refused: %s", what, old, note);
        else
            snprintf(err, errlen, "%s isn't a pnp public identity (or is from a newer pnp)", what);
        return -1;
    }
    return id_fill(id, buf + RM_MAGIC_LEN, 0, what, err, errlen);
}

/* ---- composite signatures ---- */

void rm_dg_init(struct rm_dg *g)
{
    sha3_512_init(&g->k);
    pnp_sha512_init(&g->s);
#ifdef PNP_XCHECK
    g->xc = xc_dg_new();
#endif
}
void rm_dg_update(struct rm_dg *g, const void *in, size_t n)
{
    pnp_keccak_absorb(&g->k, in, n);
    pnp_sha512_update(&g->s, in, n);
#ifdef PNP_XCHECK
    xc_dg_update(g->xc, in, n);
#endif
}
void rm_dg_final(struct rm_dg *g, uint8_t d[RM_DG])
{
    pnp_keccak_squeeze(&g->k, d, 64);
    pnp_keccak_wipe(&g->k);
    pnp_sha512_final(&g->s, d + 64);
#ifdef PNP_XCHECK
    xc_dg_final(g->xc, d);
#endif
}
void rm_dg(uint8_t d[RM_DG], const void *in, size_t n)
{
    struct rm_dg g;
    rm_dg_init(&g);
    rm_dg_update(&g, in, n);
    rm_dg_final(&g, d);
}

/* The profile and each part's label (docs/remote-format.md, "Composite signatures"): every part signs
 * X_i = LEN8(L_i) || L_i || LEN8(ctx) || ctx || F || d, so no part's input can be read as another's (or as any other
 * pnp input), and every part binds all three public keys through F. */
#define PROFILE "PNP composite v3 (ECDSA-P384 + ML-DSA-87 + SLH-DSA-SHAKE-256s)"
static const char *const LABEL[3] = {PROFILE ": ECDSA-P384", PROFILE ": ML-DSA-87", PROFILE ": SLH-DSA-SHAKE-256s"};
#define X_MAX (1 + sizeof PROFILE + 32 + 1 + 255 + RM_FP_LEN + RM_DG)

static size_t x_input(uint8_t *x, int part, const char *ctx, const uint8_t fp[RM_FP_LEN], const uint8_t *d, size_t dl)
{
    size_t ll = strlen(LABEL[part]), cl = strlen(ctx), n = 0;
    x[n++] = (uint8_t)ll;
    memcpy(x + n, LABEL[part], ll);
    n += ll;
    x[n++] = (uint8_t)cl;
    memcpy(x + n, ctx, cl);
    n += cl;
    memcpy(x + n, fp, RM_FP_LEN);
    n += RM_FP_LEN;
    memcpy(x + n, d, dl);
    return n + dl;
}

int rm_csign(uint8_t sig[RM_CSIG], const char *ctx, const uint8_t d[RM_DG], const struct rm_id *id,
             struct pnp_rng *rng, char *err, size_t errlen)
{
    uint8_t x[X_MAX], fp[RM_FP_LEN], hedge[PNP_P384_HEDGE], mrnd[PNP_MLDSA_RND], srnd[PNP_SLH_N];
    size_t cl = strlen(ctx);
    if (!id->has_sk || cl > 255) {
        snprintf(err, errlen, "signing needs a private identity");
        return -1;
    }
    if (pnp_rng_fill(rng, hedge, sizeof hedge, err, errlen) < 0 || pnp_rng_fill(rng, mrnd, sizeof mrnd, err, errlen) < 0 ||
        pnp_rng_fill(rng, srnd, sizeof srnd, err, errlen) < 0)
        return -1;
    rm_id_fp(id, fp);
    size_t xl = x_input(x, 0, ctx, fp, d, RM_DG);
    int r = pnp_p384_sign(sig, id->ec_sk, x, xl, hedge);
    if (r == 0) {
        xl = x_input(x, 1, ctx, fp, d, RM_DG);
        r = pnp_mldsa_sign(sig + PNP_P384_SIG, id->ml_seed, (const uint8_t *)ctx, cl, x, xl, mrnd);
    }
    if (r == 0) {
        xl = x_input(x, 2, ctx, fp, d, 64);
        r = pnp_slh_sign(sig + PNP_P384_SIG + PNP_MLDSA_SIG, x, xl, (const uint8_t *)ctx, cl, id->slh_sk, srnd);
    }
    explicit_bzero(hedge, sizeof hedge);
    explicit_bzero(mrnd, sizeof mrnd);
    explicit_bzero(srnd, sizeof srnd);
    if (r < 0) {
        snprintf(err, errlen, "signing failed (a damaged private identity?)");
        return -1;
    }
#ifdef PNP_XCHECK
    xc_csign(sig, ctx, d, id->pub.slh, id->pub.ec, id->pub.ml);
#endif
    return 0;
}

int rm_cverify(const uint8_t sig[RM_CSIG], const char *ctx, const uint8_t d[RM_DG], const struct rm_pub *k)
{
    uint8_t x[X_MAX], fp[RM_FP_LEN];
    size_t cl = strlen(ctx);
    if (cl > 255)
        return 0;
    rm_fingerprint(k, fp);
    /* all three, always, in this order (the quick ones first): any failure refuses, and the caller says one thing
     * for all three */
    size_t xl = x_input(x, 0, ctx, fp, d, RM_DG);
    int ok = pnp_p384_verify(sig, k->ec, x, xl) == 0;
    if (ok) {
        xl = x_input(x, 1, ctx, fp, d, RM_DG);
        ok = pnp_mldsa_verify(sig + PNP_P384_SIG, k->ml, (const uint8_t *)ctx, cl, x, xl) == 0;
    }
    if (ok) {
        xl = x_input(x, 2, ctx, fp, d, 64);
        ok = pnp_slh_verify(sig + PNP_P384_SIG + PNP_MLDSA_SIG, PNP_SLH_SIG, x, xl, (const uint8_t *)ctx, cl, k->slh);
    }
#ifdef PNP_XCHECK
    if (xc_cverify(sig, ctx, d, k->slh, k->ec, k->ml) != ok)
        xc_die("a composite signature check (pnp says %s)", ok ? "good" : "bad");
#endif
    return ok;
}

/* ---- bundles ---- */

/* both digests (rm_dg) of the first len bytes of fd, read in chunks */
static int hash_prefix(int fd, uint64_t len, uint8_t out[RM_DG])
{
    struct rm_dg s;
    uint8_t *buf = malloc(CHUNK);
    if (!buf)
        return -1;
    rm_dg_init(&s);
    for (uint64_t off = 0; off < len;) {
        size_t n = len - off < CHUNK ? (size_t)(len - off) : CHUNK;
        if (pread_full(fd, buf, n, off) < 0) {
            free(buf);
            return -1;
        }
        rm_dg_update(&s, buf, n);
        off += n;
    }
    rm_dg_final(&s, out);
    free(buf);
    return 0;
}

static uint64_t bundle_size(uint32_t count) { return RM_BUNDLE_HDR + (uint64_t)count * RM_SET_PUB + RM_CSIG; }

/* random bytes for a callback (sntrup.c): a failure is kept, and the bytes are then never used */
struct rngc {
    struct pnp_rng *rng;
    int failed;
    char *err;
    size_t errlen;
};
static void rng_cb(void *ctx, uint8_t *out, size_t n)
{
    struct rngc *c = ctx;
    if (c->failed || pnp_rng_fill(c->rng, out, n, c->err, c->errlen) < 0) {
        c->failed = 1;
        memset(out, 0, n);
    }
}
static uint64_t bkey_slots_at(uint32_t count, int prot)
{
    return RM_BKEY_HDR + (prot ? PNP_PROTECT_LEN : 0) + (uint64_t)count;
}

/* Both kinds of bundle, once their headers are filled in (hdr's ID is filled here, and copied to khdr at 8): count
 * key sets into both files, the public one signed by owner with context ctx. */
static int make_bundle(const char *pub_path, const char *priv_path, uint8_t *hdr,
                       uint8_t khdr[RM_BKEY_HDR + PNP_PROTECT_LEN], const char *ctx, const struct rm_id *owner,
                       uint32_t count, const struct pnp_protect *pp, const uint8_t *key, int force,
                       struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n), char *err, size_t errlen)
{
    struct pnp_out pub, priv;
    int pub_open = 0, priv_open = 0, ret = -1;
    const size_t setl = RM_SET_PUB, slotl = RM_SLOT, hl = RM_BUNDLE_HDR, sigl = RM_CSIG;
    uint8_t *pk = malloc(setl), *slot = malloc(slotl), *sig = malloc(sigl);
    uint8_t digest[RM_DG], seed[112];
    struct rm_dg hs;
    memset(seed, 0, sizeof seed);
    if (!pk || !slot || !sig) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (pnp_rng_fill(rng, hdr + 8, RM_ID_LEN, err, errlen) < 0)
        goto out;
    memcpy(khdr + 8, hdr + 8, RM_ID_LEN);
    size_t klen = RM_BKEY_HDR + (pp ? PNP_PROTECT_LEN : 0);
    if (pp)
        pnp_protect_encode(pp, khdr + RM_BKEY_HDR);

    if (pnp_out_open(&priv, priv_path, 0600, err, errlen) < 0)
        goto out;
    priv_open = 1;
    if (pnp_out_open(&pub, pub_path, 0644, err, errlen) < 0)
        goto out;
    pub_open = 1;
    rm_dg_init(&hs);
    rm_dg_update(&hs, hdr, hl);
    if (pnp_write_all(pub.fd, hdr, hl) < 0 || pnp_write_all(priv.fd, khdr, klen) < 0)
        goto werr;
    memset(slot, 0, count < slotl ? count : slotl); /* the state bytes: all unused */
    for (uint32_t done = 0; done < count;) {
        uint32_t n = count - done < slotl ? count - done : (uint32_t)slotl;
        if (pnp_write_all(priv.fd, slot, n) < 0)
            goto werr;
        done += n;
    }
    for (uint32_t i = 0; i < count; i++) {
        uint8_t *mce_pk = pk + RM_SET_MCE, *fr_pk = pk + RM_SET_FR, *ml_pk = pk + RM_SET_ML, *hq_pk = pk + RM_SET_HQ;
        uint8_t *nt_pk = pk + RM_SET_NT, *p_pk = pk + RM_SET_P;
        uint8_t *mce_sk = slot + RM_SLOT_MCE, *fr_sk = slot + RM_SLOT_FR, *ml_sk = slot + RM_SLOT_ML;
        uint8_t *hq_sk = slot + RM_SLOT_HQ, *nt_sk = slot + RM_SLOT_NT, *p_sk = slot + RM_SLOT_P;
        if (pnp_rng_fill(rng, seed, PNP_MCE_SEED, err, errlen) < 0)
            goto out;
        if (pnp_mce_keygen(mce_pk, mce_sk, seed) < 0) {
            snprintf(err, errlen, "Classic McEliece key generation failed (out of memory?)");
            goto out;
        }
#ifdef PNP_XCHECK
        xc_keyset(XC_MCE, seed, PNP_MCE_SEED, mce_pk, mce_sk);
#endif
        if (pnp_rng_fill(rng, seed, PNP_FRODO_KEYGEN_RND, err, errlen) < 0)
            goto out;
        pnp_frodo_keygen(fr_pk, fr_sk, seed);
#ifdef PNP_XCHECK
        xc_keyset(XC_FRODO, seed, PNP_FRODO_KEYGEN_RND, fr_pk, fr_sk);
#endif
        if (pnp_rng_fill(rng, seed, PNP_MLKEM_KEYGEN_RND, err, errlen) < 0)
            goto out;
        pnp_mlkem_keygen(ml_pk, ml_sk, seed);
#ifdef PNP_XCHECK
        xc_keyset(XC_MLKEM, seed, PNP_MLKEM_KEYGEN_RND, ml_pk, ml_sk);
#endif
        if (pnp_rng_fill(rng, seed, PNP_HQC_KEYGEN_RND, err, errlen) < 0)
            goto out;
        if (pnp_hqc_keygen(hq_pk, hq_sk, seed) < 0) {
            snprintf(err, errlen, "HQC key generation failed (out of memory?)");
            goto out;
        }
        struct rngc rc = {rng, 0, err, errlen}; /* sntrup1277 reads its bytes as the reference code does (sntrup.h) */
        pnp_sntrup_keypair(&PNP_SNTRUP1277, nt_pk, nt_sk, rng_cb, &rc);
        if (rc.failed)
            goto out;
        do { /* ECDH P-384: a scalar in [1, n - 1], drawn again otherwise */
            if (pnp_rng_fill(rng, p_sk, PNP_P384_SK, err, errlen) < 0)
                goto out;
        } while (!pnp_p384_sk_ok(p_sk));
        if (pnp_p384_pub(p_pk, p_sk) < 0) {
            snprintf(err, errlen, "P-384 key generation failed (a bug in pnp)");
            goto out;
        }
        pnp_sha3_256(slot, mce_pk, PNP_MCE_PK);
        pnp_sha3_256(slot + 32, fr_pk, PNP_FRODO_PK);
        pnp_sha3_256(slot + 64, ml_pk, PNP_MLKEM_PK);
        pnp_sha3_256(slot + 96, hq_pk, PNP_HQC_PK);
#ifdef PNP_XCHECK
        xc_keyset(XC_P384, p_sk, PNP_P384_SK, p_pk, NULL);
        xc_sha3_256(slot, mce_pk, PNP_MCE_PK);
        xc_sha3_256(slot + 32, fr_pk, PNP_FRODO_PK);
        xc_sha3_256(slot + 64, ml_pk, PNP_MLKEM_PK);
        xc_sha3_256(slot + 96, hq_pk, PNP_HQC_PK);
#endif
        if (pp) {
            struct pnp_chacha20 c;
            pnp_protect_stream(&c, key, (int)i + 1);
            pnp_chacha20_xor(&c, slot, slotl);
            explicit_bzero(&c, sizeof c);
        }
        rm_dg_update(&hs, pk, setl);
        if (pnp_write_all(pub.fd, pk, setl) < 0 || pnp_write_all(priv.fd, slot, slotl) < 0)
            goto werr;
        if (progress)
            progress(i + 1, count);
    }
    rm_dg_final(&hs, digest);
    if (rm_csign(sig, ctx, digest, owner, rng, err, errlen) < 0)
        goto out;
    if (pnp_write_all(pub.fd, sig, sigl) < 0)
        goto werr;
    if (pnp_out_commit(&priv, force, err, errlen) < 0)
        goto out;
    if (pnp_out_commit(&pub, force, err, errlen) < 0) {
        pnp_out_unplace(&priv);
        goto out;
    }
    ret = 0;
    goto out;
werr:
    fail(err, errlen, "can't write the bundle", NULL);
out:
    if (priv_open)
        pnp_out_discard(&priv);
    if (pub_open)
        pnp_out_discard(&pub);
    if (slot)
        explicit_bzero(slot, slotl);
    free(pk);
    free(slot);
    free(sig);
    explicit_bzero(seed, sizeof seed);
    return ret;
}

/* public bundle header offsets (docs/remote-format.md): paired, then drop; the private drop bundle's */
enum { PB_CREATED = 24, PB_EXPIRES = 28, PB_COUNT = 32, PB_PUB = 36, PB_LABEL = 2741, PB_FOR = 2806 };
enum { DB_CREATED = 24, DB_START = 28, DB_DAYS = 32, DB_COUNT = 36, DB_PUB = 40, DB_LABEL = 2745, DB_GRACE = 2810 };
enum { DK_COUNT = 24, DK_START = 28, DK_DAYS = 32, DK_GRACE = 36 };
_Static_assert(PB_LABEL == PB_PUB + RM_PUB_LEN && PB_FOR + RM_FP_LEN <= RM_BUNDLE_HDR, "paired bundle header");
_Static_assert(DB_LABEL == DB_PUB + RM_PUB_LEN && DB_GRACE + 4 <= RM_BUNDLE_HDR, "drop bundle header");

int rm_bundle_make(const char *pub_path, const char *priv_path, const struct rm_id *owner,
                   const uint8_t for_fp[RM_FP_LEN], uint32_t count, int32_t expires, const struct pnp_protect *pp,
                   const uint8_t *key, int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n),
                   char *err, size_t errlen)
{
    if (!owner->has_sk || count < 1 || count > RM_MAX_KEYS) {
        snprintf(err, errlen, "a bundle holds 1 to %d keys and needs the owner's private identity", RM_MAX_KEYS);
        return -1;
    }
    uint8_t hdr[RM_BUNDLE_HDR], khdr[RM_BKEY_HDR + PNP_PROTECT_LEN];
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, RM_MAGIC_BUNDLE, RM_MAGIC_LEN);
    put32(hdr + PB_CREATED, (uint32_t)grp_today(0));
    put32(hdr + PB_EXPIRES, (uint32_t)expires);
    put32(hdr + PB_COUNT, count);
    rm_pub_put(hdr + PB_PUB, &owner->pub);
    hdr[PB_LABEL] = (uint8_t)strlen(owner->label);
    memcpy(hdr + PB_LABEL + 1, owner->label, strlen(owner->label));
    memcpy(hdr + PB_FOR, for_fp, RM_FP_LEN);
    memset(khdr, 0, sizeof khdr);
    memcpy(khdr, pp ? RM_MAGIC_BKEY_P : RM_MAGIC_BKEY, RM_MAGIC_LEN);
    put32(khdr + 24, count);
    put32(khdr + 28, (uint32_t)expires);
    memcpy(khdr + 32, for_fp, RM_FP_LEN);
    return make_bundle(pub_path, priv_path, hdr, khdr, CTX_BUNDLE, owner, count, pp, key, force, rng, progress, err,
                       errlen);
}

/* Callers pass bounded values (start <= 2932896, days <= 366, idx < 1000), but the sum is done in 64 bits and
 * clamped anyway, so a value that slipped past a check can't wrap a date round into the past. */
void rm_drop_window(int32_t start, uint32_t days, uint32_t idx, int32_t *first, int32_t *last)
{
    int64_t f = (int64_t)start + (int64_t)idx * days, l = f + days - 1;
    *first = f > INT32_MAX ? INT32_MAX : (int32_t)f;
    *last = l > INT32_MAX ? INT32_MAX : (int32_t)l;
}

int rm_drop_make(const char *pub_path, const char *priv_path, const struct rm_id *owner, uint32_t count,
                 int32_t start, uint32_t days, uint32_t grace, const struct pnp_protect *pp, const uint8_t *key,
                 int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n), char *err,
                 size_t errlen)
{
    if (!owner->has_sk || count < 1 || count > RM_MAX_KEYS || days < 1 || days > RM_DROP_DAYS_MAX ||
        grace > RM_GRACE_MAX || start < 0) {
        snprintf(err, errlen, "a drop bundle holds 1 to %d keys of 1 to %d days each, kept up to %d days after, "
                 "and needs the owner's private identity", RM_MAX_KEYS, RM_DROP_DAYS_MAX, RM_GRACE_MAX);
        return -1;
    }
    uint8_t hdr[RM_BUNDLE_HDR], khdr[RM_BKEY_HDR + PNP_PROTECT_LEN];
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, RM_MAGIC_DROP, RM_MAGIC_LEN);
    put32(hdr + DB_CREATED, (uint32_t)grp_today(0));
    put32(hdr + DB_START, (uint32_t)start);
    put32(hdr + DB_DAYS, days);
    put32(hdr + DB_COUNT, count);
    rm_pub_put(hdr + DB_PUB, &owner->pub);
    hdr[DB_LABEL] = (uint8_t)strlen(owner->label);
    memcpy(hdr + DB_LABEL + 1, owner->label, strlen(owner->label));
    put32(hdr + DB_GRACE, grace);
    memset(khdr, 0, sizeof khdr);
    memcpy(khdr, pp ? RM_MAGIC_DKEY_P : RM_MAGIC_DKEY, RM_MAGIC_LEN);
    put32(khdr + DK_COUNT, count);
    put32(khdr + DK_START, (uint32_t)start);
    put32(khdr + DK_DAYS, days);
    put32(khdr + DK_GRACE, grace);
    return make_bundle(pub_path, priv_path, hdr, khdr, CTX_DROP_BUNDLE, owner, count, pp, key, force, rng, progress,
                       err, errlen);
}

int rm_bundle_read(const char *path, struct rm_bundle *b, char *err, size_t errlen)
{
    uint8_t hdr[RM_BUNDLE_HDR], digest[RM_DG];
    uint8_t *sig = NULL, *keys = NULL;
    int ret = -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "can't open", path);
    struct stat st;
    int ok = 0, drop = 0;
    const char *old = NULL, *note = NULL;
    if (fstat(fd, &st) == 0 && pread_full(fd, hdr, RM_MAGIC_LEN, 0) == 0) {
        drop = !memcmp(hdr, RM_MAGIC_DROP, RM_MAGIC_LEN);
        old = rm_retired(hdr, RM_MAGIC_LEN, &note);
        ok = (drop || !memcmp(hdr, RM_MAGIC_BUNDLE, RM_MAGIC_LEN)) && pread_full(fd, hdr, RM_BUNDLE_HDR, 0) == 0;
    }
    if (!ok) {
        if (old)
            snprintf(err, errlen, "%s is %s, refused: %s", path, old, note);
        else
            snprintf(err, errlen, "%s isn't a pnp key bundle (or is from a newer pnp)", path);
        goto out;
    }
    memset(b, 0, sizeof *b);
    memcpy(b->id, hdr + 8, RM_ID_LEN);
    b->drop = drop;
    const uint8_t *label = hdr + (drop ? DB_LABEL : PB_LABEL);
    int bad_owner;
    if (drop) {
        b->created = (int32_t)get32(hdr + DB_CREATED);
        b->start = (int32_t)get32(hdr + DB_START);
        b->days = get32(hdr + DB_DAYS);
        b->count = get32(hdr + DB_COUNT);
        b->grace = get32(hdr + DB_GRACE);
        bad_owner = rm_pub_get(&b->owner, hdr + DB_PUB) < 0;
    } else {
        b->created = (int32_t)get32(hdr + PB_CREATED);
        b->expires = (int32_t)get32(hdr + PB_EXPIRES);
        b->count = get32(hdr + PB_COUNT);
        bad_owner = rm_pub_get(&b->owner, hdr + PB_PUB) < 0;
        memcpy(b->for_fp, hdr + PB_FOR, RM_FP_LEN);
    }
    if (b->count >= 1 && b->count <= RM_MAX_KEYS &&
        (uint64_t)st.st_size == RM_BUNDLE_HDR + (uint64_t)b->count * RM_PRE_HQC_SET + RM_CSIG) {
        snprintf(err, errlen, "%s: a Remote v3 bundle without HQC keys, refused: %s; ask its owner for a new one", path,
                 RM_PRE_HQC_NOTE);
        goto out;
    }
    if (b->count < 1 || b->count > RM_MAX_KEYS || label[0] == 0 || label[0] > RM_LABEL_MAX ||
        memchr(label + 1, 0, label[0]) || (uint64_t)st.st_size != bundle_size(b->count) ||
        (drop && (b->days < 1 || b->days > RM_DROP_DAYS_MAX || b->grace > RM_GRACE_MAX || b->start < 0 ||
                  b->start > 2932896))) {
        snprintf(err, errlen, "%s: a damaged or incomplete bundle", path);
        goto out;
    }
    if (bad_owner) {
        snprintf(err, errlen, "%s: its owner's P-384 key isn't a point on the curve: the bundle is refused", path);
        goto out;
    }
    memcpy(b->owner_label, label + 1, label[0]);
    if (drop) {
        int32_t first;
        rm_drop_window(b->start, b->days, b->count - 1, &first, &b->expires);
    }
    sig = malloc(RM_CSIG);
    keys = malloc(PNP_HQC_PK + PNP_SNTRUP1277_PK + PNP_P384_PK);
    uint64_t signed_len = (uint64_t)st.st_size - RM_CSIG;
    if (!sig || !keys || hash_prefix(fd, signed_len, digest) < 0 || pread_full(fd, sig, RM_CSIG, signed_len) < 0) {
        fail(err, errlen, "can't read", path);
        goto out;
    }
    if (!rm_cverify(sig, drop ? CTX_DROP_BUNDLE : CTX_BUNDLE, digest, &b->owner)) {
        snprintf(err, errlen, "%s: its owner's signature doesn't match (damaged or altered)", path);
        goto out;
    }
    /* every key set's HQC key with its padding bits zero, sntrup1277 key in its one encoding and P-384 key a point
     * on the curve (docs/remote-format.md, "Reading a bundle"): the owner signed them, but an owner's mistake must
     * not reach a sender */
    for (uint32_t i = 0; i < b->count; i++) {
        uint64_t at = RM_BUNDLE_HDR + (uint64_t)i * RM_SET_PUB + RM_SET_HQ;
        if (pread_full(fd, keys, PNP_HQC_PK + PNP_SNTRUP1277_PK + PNP_P384_PK, at) < 0) {
            fail(err, errlen, "can't read", path);
            goto out;
        }
        const uint8_t *nt = keys + PNP_HQC_PK, *pt = nt + PNP_SNTRUP1277_PK;
        const char *bad = !pnp_hqc_pk_ok(keys)                     ? "HQC key has a padding bit set"
                          : !pnp_sntrup_pk_ok(&PNP_SNTRUP1277, nt) ? "sntrup1277 key isn't in its one encoding"
                          : !pnp_p384_pk_ok(pt)                    ? "P-384 key isn't a point on the curve"
                                                                   : NULL;
        if (bad) {
            snprintf(err, errlen, "%s: key %u's %s: the bundle is refused", path, i + 1, bad);
            goto out;
        }
    }
    ret = 0;
out:
    free(sig);
    free(keys);
    close(fd);
    return ret;
}

int rm_bkey_read(const char *path, struct rm_bkey *k, uint8_t *states, size_t states_len, char *err, size_t errlen)
{
    uint8_t hdr[RM_BKEY_HDR + PNP_PROTECT_LEN];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "can't open", path);
    struct stat st;
    int ret = -1;
    memset(k, 0, sizeof *k);
    /* the magic first, so a retired v1 file is named as such however short it is */
    const char *note, *old = pread_full(fd, hdr, RM_MAGIC_LEN, 0) == 0 ? rm_retired(hdr, RM_MAGIC_LEN, &note) : NULL;
    if (old) {
        snprintf(err, errlen, "%s is %s, refused: %s", path, old, note);
        goto out;
    }
    if (fstat(fd, &st) < 0 || pread_full(fd, hdr, RM_BKEY_HDR, 0) < 0) {
        snprintf(err, errlen, "%s isn't a pnp private bundle", path);
        goto out;
    }
    static const char *const magics[4] = {RM_MAGIC_BKEY, RM_MAGIC_BKEY_P, RM_MAGIC_DKEY, RM_MAGIC_DKEY_P};
    int m = 0;
    while (m < 4 && memcmp(hdr, magics[m], RM_MAGIC_LEN))
        m++;
    if (m == 4) {
        snprintf(err, errlen, "%s isn't a pnp private bundle (or is from a newer pnp)", path);
        goto out;
    }
    k->prot = m & 1;
    k->drop = (m >> 1) & 1;
    memcpy(k->id, hdr + 8, RM_ID_LEN);
    k->count = get32(hdr + 24);
    if (k->drop) {
        k->start = (int32_t)get32(hdr + DK_START);
        k->days = get32(hdr + DK_DAYS);
        k->grace = get32(hdr + DK_GRACE);
    } else {
        k->expires = (int32_t)get32(hdr + 28);
        memcpy(k->for_fp, hdr + 32, RM_FP_LEN);
    }
    if (k->count >= 1 && k->count <= RM_MAX_KEYS &&
        (uint64_t)st.st_size == bkey_slots_at(k->count, k->prot) + (uint64_t)k->count * RM_PRE_HQC_SLOT) {
        snprintf(err, errlen, "%s: a Remote v3 private bundle without HQC keys, refused: %s", path, RM_PRE_HQC_NOTE);
        goto out;
    }
    if (k->count < 1 || k->count > RM_MAX_KEYS ||
        (k->drop && (k->days < 1 || k->days > RM_DROP_DAYS_MAX || k->grace > RM_GRACE_MAX || k->start < 0 ||
                     k->start > 2932896)) ||
        (uint64_t)st.st_size != bkey_slots_at(k->count, k->prot) + (uint64_t)k->count * RM_SLOT) {
        snprintf(err, errlen, "%s: a damaged or incomplete private bundle", path);
        goto out;
    }
    if (k->drop) { /* only now: start, days and count are within bounds */
        int32_t first;
        rm_drop_window(k->start, k->days, k->count - 1, &first, &k->expires);
    }
    if (k->prot && (pread_full(fd, hdr + RM_BKEY_HDR, PNP_PROTECT_LEN, RM_BKEY_HDR) < 0 ||
                    pnp_protect_decode(&k->pp, hdr + RM_BKEY_HDR) < 0)) {
        snprintf(err, errlen, "%s: its passphrase settings are damaged or out of bounds", path);
        goto out;
    }
    if (states && (states_len < k->count ||
                   pread_full(fd, states, k->count, RM_BKEY_HDR + (k->prot ? PNP_PROTECT_LEN : 0)) < 0)) {
        fail(err, errlen, "can't read", path);
        goto out;
    }
    ret = 0;
out:
    close(fd);
    return ret;
}

/* ---- packages ---- */

static uint64_t auto_size(uint64_t len)
{
    uint64_t n = RM_PKG_MIN_N;
    while (n < len + RM_ROOM && n < RM_PKG_MAX_N)
        n <<= 1;
    return n;
}

/* ---- several files in one package: the list of names and sizes, inside the container */

int rm_name_ok(const char *name, size_t len)
{
    if (len < 1 || len > 255 || memchr(name, '/', len) || memchr(name, 0, len))
        return 0;
    return !(len == 1 && name[0] == '.') && !(len == 2 && name[0] == '.' && name[1] == '.');
}

void rm_list_free(struct rm_list *l)
{
    free(l->names);
    free(l->sizes);
    memset(l, 0, sizeof *l);
}

int rm_list_parse(const uint8_t *b, size_t have, struct rm_list *l, char *err, size_t errlen)
{
    memset(l, 0, sizeof *l);
    if (have < 4)
        return 0;
    uint32_t count = get32(b);
    if (count < 2 || count > RM_FILES_MAX) {
        snprintf(err, errlen, "damaged list of files (%u files)", count);
        return -1;
    }
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) { /* first pass: is it all here, and well formed? */
        if (pos + 1 > have)
            return 0;
        size_t nl = b[pos];
        if (pos + 1 + nl + 8 > have)
            return 0;
        if (!rm_name_ok((const char *)b + pos + 1, nl)) {
            snprintf(err, errlen, "damaged list of files (a name that can't be a file name)");
            return -1;
        }
        pos += 1 + nl + 8;
    }
    l->names = calloc(count, sizeof *l->names);
    l->sizes = calloc(count, sizeof *l->sizes);
    if (!l->names || !l->sizes) {
        rm_list_free(l);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        size_t nl = b[pos];
        memcpy(l->names[i], b + pos + 1, nl);
        l->sizes[i] = get64(b + pos + 1 + nl);
        pos += 1 + nl + 8;
        for (uint32_t j = 0; j < i; j++)
            if (!strcmp(l->names[i], l->names[j])) {
                rm_list_free(l);
                snprintf(err, errlen, "damaged list of files (a name twice)");
                return -1;
            }
        if (l->sizes[i] > RM_PKG_MAX_N) {
            rm_list_free(l);
            snprintf(err, errlen, "damaged list of files (a size too large)");
            return -1;
        }
    }
    l->count = count;
    l->len = pos;
    return 1;
}

/* the bytes that follow the container's length field: R and the reply bundle, then the list (several files only),
 * then each file in turn */
struct src {
    int nin, cur;
    const int *fds;
    const uint64_t *sizes;
    const char *const *paths;
    uint64_t left; /* still to read from file cur */
    const uint8_t *list;
    size_t llen, lpos;
    const uint8_t *pre; /* R */
    size_t plen, ppos;
    int rfd;            /* the reply bundle */
    uint64_t rleft;
};

/* fills want bytes: 0, or -1 with err (a file shorter than when it was measured) */
static int src_read(struct src *s, uint8_t *buf, size_t want, char *err, size_t errlen)
{
    size_t got = 0;
    while (got < want) {
        if (s->ppos < s->plen) {
            size_t k = want - got < s->plen - s->ppos ? want - got : s->plen - s->ppos;
            memcpy(buf + got, s->pre + s->ppos, k);
            s->ppos += k, got += k;
            continue;
        }
        if (s->rleft) {
            size_t k = want - got < s->rleft ? want - got : (size_t)s->rleft;
            ssize_t r = read(s->rfd, buf + got, k);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0) {
                snprintf(err, errlen, "can't read the reply bundle (or it got shorter)");
                return -1;
            }
            got += (size_t)r, s->rleft -= (uint64_t)r;
            continue;
        }
        if (s->lpos < s->llen) {
            size_t k = want - got < s->llen - s->lpos ? want - got : s->llen - s->lpos;
            memcpy(buf + got, s->list + s->lpos, k);
            s->lpos += k, got += k;
            continue;
        }
        if (s->left == 0) {
            if (++s->cur >= s->nin)
                break;
            s->left = s->sizes[s->cur];
            continue;
        }
        size_t k = want - got < s->left ? want - got : (size_t)s->left;
        ssize_t r = read(s->fds[s->cur], buf + got, k);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            snprintf(err, errlen, "can't read %s (or it got shorter while it was being encrypted)", s->paths[s->cur]);
            return -1;
        }
        got += (size_t)r, s->left -= (uint64_t)r;
    }
    if (got < want) {
        snprintf(err, errlen, "the files got shorter while they were being encrypted");
        return -1;
    }
    return 0;
}

/* Opens and measures every input (nin of them, each a regular file); with several, makes the list of their names
 * and sizes (*list malloc'd). *len: the bytes they take in the contents (the files, and the list). 0, or -1 with
 * err (fds opened so far are the caller's to close). */
static int inputs_open(const char *const *in_paths, int nin, int *fds, uint64_t *sizes, uint8_t **list,
                       size_t *llen, uint64_t *len, char *err, size_t errlen)
{
    *len = 0;
    *llen = 0;
    if (nin < 1 || nin > RM_FILES_MAX) {
        snprintf(err, errlen, "a remote package holds 1 to %d files", RM_FILES_MAX);
        return -1;
    }
    for (int i = 0; i < nin; i++) { /* every file opened and measured first */
        struct stat st;
        fds[i] = open(in_paths[i], O_RDONLY | O_CLOEXEC);
        if (fds[i] < 0 || fstat(fds[i], &st) < 0)
            return fail(err, errlen, "can't open", in_paths[i]);
        if (!S_ISREG(st.st_mode)) {
            snprintf(err, errlen, "%s isn't a regular file", in_paths[i]);
            return -1;
        }
        sizes[i] = (uint64_t)st.st_size;
        *len += sizes[i];
        if (*len > RM_PKG_MAX_N) {
            snprintf(err, errlen, "the files don't fit: a remote package holds at most 256 GiB");
            return -1;
        }
    }
    if (nin == 1)
        return 0;
    uint8_t *l = *list = malloc(RM_LIST_MAX); /* several: names, all different */
    if (!l) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    put32(l, (uint32_t)nin);
    size_t n = 4;
    for (int i = 0; i < nin; i++) {
        const char *slash = strrchr(in_paths[i], '/'), *name = slash ? slash + 1 : in_paths[i];
        size_t nl = strlen(name);
        if (!rm_name_ok(name, nl)) {
            snprintf(err, errlen, "%s: its name can't go in a package (1-255 bytes, a file's own name)", in_paths[i]);
            return -1;
        }
        for (size_t at = 4; at < n; at += 1 + l[at] + 8)
            if (l[at] == nl && !memcmp(l + at + 1, name, nl)) {
                snprintf(err, errlen, "two files are named %s: a package needs every name different", name);
                return -1;
            }
        l[n] = (uint8_t)nl;
        memcpy(l + n + 1, name, nl);
        put64(l + n + 1 + nl, sizes[i]);
        n += 1 + nl + 8;
    }
    *llen = n;
    *len += n;
    return 0;
}

int rm_pkg_peek(const char *path, struct rm_pkg *p, char *err, size_t errlen)
{
    uint8_t h[RM_MAGIC_LEN + RM_ID_LEN + 4], nb[8], ob[8];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "can't open", path);
    struct stat st;
    memset(p, 0, sizeof *p);
    int got = pread_full(fd, h, RM_MAGIC_LEN, 0) == 0; /* the magic alone first: a short retired file is named too */
    int ok = got && fstat(fd, &st) == 0 && pread_full(fd, h, sizeof h, 0) == 0 &&
             !memcmp(h, RM_MAGIC_ENV, RM_MAGIC_LEN) && pread_full(fd, nb, 8, RM_PKG_HDR - 8) == 0 &&
             pread_full(fd, ob, 8, RM_PRE_HQC_N_AT) == 0;
    close(fd);
    if (!ok) {
        const char *note = NULL, *old = got ? rm_retired(h, RM_MAGIC_LEN, &note) : NULL;
        if (old)
            snprintf(err, errlen, "%s is %s, refused: %s", path, old, note);
        else
            snprintf(err, errlen, "%s isn't a pnp remote package", path);
        return -1;
    }
    memcpy(p->bundle_id, h + 8, RM_ID_LEN);
    p->idx = get32(h + 24);
    p->n = get64(nb);
    uint64_t on = get64(ob);
    if ((uint64_t)st.st_size != RM_BODY + p->n && on >= RM_PKG_MIN_N && on <= RM_PKG_MAX_N &&
        (uint64_t)st.st_size == RM_PRE_HQC_BODY + on) {
        snprintf(err, errlen, "%s: a Remote v3 package without an HQC ciphertext, refused: %s", path, RM_PRE_HQC_NOTE);
        return -1;
    }
    if (p->n < RM_PKG_MIN_N || p->n > RM_PKG_MAX_N || (uint64_t)st.st_size != RM_BODY + p->n) {
        snprintf(err, errlen, "%s: a damaged or incomplete remote package", path);
        return -1;
    }
    return 0;
}

/* The private bundle's lock (flock(2)). Every pnp process holds it from reading a key's state byte until it has
 * finished with the key: exclusive when the key may be destroyed (a paired decrypt, retiring, the sweep), shared when
 * it only reads (--verify, a drop key, which opens many packages). Without it, two pnp processes could both read
 * "unused", both decrypt a package with the same paired key and only then destroy it, so single use would hold only
 * for runs one after another. The lock binds pnp processes using this file (flock is advisory); a copy of the bundle
 * file is beyond its reach (docs/remote.md "Single use"). waiting: told once if another process holds it. */
static int bkey_lock(int fd, int op, const char *path, void (*waiting)(const char *), char *err, size_t errlen)
{
    if (flock(fd, op | LOCK_NB) == 0)
        return 0;
    if (errno == EWOULDBLOCK) {
        if (waiting)
            waiting(path);
        if (flock(fd, op) == 0)
            return 0;
    }
    if (errno == EINTR)
        snprintf(err, errlen, "stopped while waiting for another pnp to finish with %s; the key was kept", path);
    else
        fail(err, errlen, "can't lock", path);
    return -1;
}

/* rm_bkey_destroy's steps on an open, locked file: the slot zeroed and fsynced first, then the state byte set and
 * fsynced. Stopped between the two, the slot is zeros under an "unused" byte: the key is gone either way, and
 * rm_env_decrypt recognises such a slot. This order never leaves a key behind a "destroyed" byte. 0, -1 (slot not
 * zeroed: the key is still there) or -2 (zeroed, byte not set). */
static int bkey_destroy_fd(int fd, const struct rm_bkey *k, uint32_t idx)
{
    const size_t sl = RM_SLOT;
    uint8_t one = 1;
    uint64_t base = bkey_slots_at(k->count, k->prot);
    const char *tf = NULL;
#ifdef PNP_TEST
    tf = getenv("PNP_TEST_DESTROY_FAIL"); /* test hook: "slot" fails before the slot is zeroed, "state" after it */
#endif
    uint8_t *z = calloc(1, sl);
    int ok = z && !(tf && !strcmp(tf, "slot")) &&
             pwrite(fd, z, sl, (off_t)(base + (uint64_t)idx * sl)) == (ssize_t)sl && fsync(fd) == 0;
    free(z);
    if (!ok)
        return -1;
    if ((tf && !strcmp(tf, "state")) || pwrite(fd, &one, 1, (off_t)(base - k->count + idx)) != 1 || fsync(fd) != 0)
        return -2;
    return 0;
}

int rm_bkey_destroy(const char *path, const struct rm_bkey *k, uint32_t idx, char *err, size_t errlen)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "the key couldn't be destroyed: can't open", path);
    char e2[512];
    if (bkey_lock(fd, LOCK_EX, path, NULL, e2, sizeof e2) < 0) {
        close(fd);
        snprintf(err, errlen, "the key couldn't be destroyed: %s", e2);
        return -1;
    }
    int r = bkey_destroy_fd(fd, k, idx);
    int e = errno;
    close(fd); /* the lock goes with it */
    errno = e;
    if (r == -1)
        return fail(err, errlen, "the key couldn't be destroyed in", path);
    if (r == -2)
        snprintf(err, errlen, "key %u in %s was overwritten with zeros, but its state byte couldn't be set: the key "
                 "is gone, and a later run that reads it says so", (unsigned)idx + 1, path);
    return r;
}

int rm_drop_sweep(const char *path, int32_t today, char *err, size_t errlen)
{
    struct rm_bkey k;
    uint8_t states[RM_MAX_KEYS];
    if (rm_bkey_read(path, &k, states, sizeof states, err, errlen) < 0)
        return -1;
    if (!k.drop) {
        snprintf(err, errlen, "%s isn't a private drop bundle", path);
        return -1;
    }
    int n = 0;
    for (uint32_t i = 0; i < k.count; i++) {
        int32_t first, last;
        rm_drop_window(k.start, k.days, i, &first, &last);
        if (states[i] == 0 && today > last + (int32_t)k.grace) {
            if (rm_bkey_destroy(path, &k, i, err, errlen) < 0)
                return -1;
            n++;
        }
    }
    return n;
}

/* Where a package's several files go: the list is gathered first, then each file is written in turn into a
 * hidden folder beside the output (nothing under the real name until every check has passed). */
struct msink {
    int verify, dirfd, fd;
    char *tmp;             /* the hidden folder */
    uint8_t *list;         /* the list as it arrives */
    size_t lhave;
    struct rm_list l;      /* once whole */
    uint32_t cur, made;    /* the file being written; how many have been created */
    uint64_t left;         /* bytes still to come for file cur */
};

static int ms_fail(char *err, size_t errlen, const char *what, const char *name)
{
    snprintf(err, errlen, "%s %s: %s", what, name, strerror(errno));
    return -1;
}

/* opens file cur (and creates any empty files up to the next one with bytes); 0, or -1 with err */
static int ms_next(struct msink *m, char *err, size_t errlen)
{
    while (m->cur < m->l.count && m->fd < 0) {
        if (!m->verify) {
            m->fd = openat(m->dirfd, m->l.names[m->cur], O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (m->fd < 0)
                return ms_fail(err, errlen, "can't make", m->l.names[m->cur]);
            m->made++;
        } else {
            m->fd = INT32_MAX; /* checking only: a stand-in that's never written to */
        }
        m->left = m->l.sizes[m->cur];
        if (m->left == 0) { /* an empty file: done at once */
            if (!m->verify && (fsync(m->fd) < 0 || close(m->fd) < 0))
                return ms_fail(err, errlen, "can't write", m->l.names[m->cur]);
            m->fd = -1;
            m->cur++;
        }
    }
    return 0;
}

static int ms_files(struct msink *m, const uint8_t *d, size_t k, char *err, size_t errlen)
{
    while (k) {
        if (ms_next(m, err, errlen) < 0)
            return -1;
        if (m->cur >= m->l.count) {
            snprintf(err, errlen, "damaged package: more bytes than its list of files holds");
            return -1;
        }
        size_t w = k < m->left ? k : (size_t)m->left;
        if (!m->verify && pnp_write_all(m->fd, d, w) < 0)
            return ms_fail(err, errlen, "can't write", m->l.names[m->cur]);
        d += w, k -= w, m->left -= w;
        if (m->left == 0) {
            if (!m->verify && (fsync(m->fd) < 0 || close(m->fd) < 0))
                return ms_fail(err, errlen, "can't write", m->l.names[m->cur]);
            m->fd = -1;
            m->cur++;
        }
    }
    return 0;
}

/* the contents (after the length field): the list until it's whole, then the files. total: the contents' length */
static int ms_feed(struct msink *m, const uint8_t *d, size_t k, uint64_t total, char *err, size_t errlen)
{
    if (!m->l.count) {
        size_t take = k < RM_LIST_MAX - m->lhave ? k : RM_LIST_MAX - m->lhave;
        memcpy(m->list + m->lhave, d, take);
        m->lhave += take, d += take, k -= take;
        int r = rm_list_parse(m->list, m->lhave, &m->l, err, errlen);
        if (r < 0)
            return -1;
        if (r == 0) {
            if (m->lhave == RM_LIST_MAX || m->lhave >= total) {
                snprintf(err, errlen, "damaged package: its list of files is cut short");
                return -1;
            }
            return 0;
        }
        uint64_t sum = m->l.len;
        for (uint32_t i = 0; i < m->l.count; i++)
            sum += m->l.sizes[i];
        if (sum != total) {
            snprintf(err, errlen, "damaged package: its list of files doesn't add up to its contents");
            return -1;
        }
        if (ms_files(m, m->list + m->l.len, m->lhave - m->l.len, err, errlen) < 0)
            return -1;
    }
    return ms_files(m, d, k, err, errlen);
}

/* removes what was made (on failure) */
static void ms_discard(struct msink *m)
{
    if (m->fd >= 0 && m->fd != INT32_MAX)
        close(m->fd);
    m->fd = -1;
    for (uint32_t i = 0; m->dirfd >= 0 && i < m->made && i < m->l.count; i++)
        unlinkat(m->dirfd, m->l.names[i], 0);
    if (m->dirfd >= 0)
        close(m->dirfd);
    m->dirfd = -1;
    if (m->tmp)
        rmdir(m->tmp);
    free(m->tmp);
    m->tmp = NULL;
}

/* after every check: the hidden folder becomes out_path (an existing one refused, or with force moved aside) */
static int ms_commit(struct msink *m, const char *out_path, int force, char *err, size_t errlen)
{
    if (ms_next(m, err, errlen) < 0) /* empty files at the end */
        return -1;
    if (m->cur != m->l.count) {
        snprintf(err, errlen, "damaged package: fewer bytes than its list of files holds");
        return -1;
    }
    if (fsync(m->dirfd) < 0)
        return ms_fail(err, errlen, "can't write", m->tmp);
    struct stat st;
    char aside[4096 + 32] = "";
    if (lstat(out_path, &st) == 0) {
        if (!force) {
            snprintf(err, errlen, "%s already exists (use -f to move it aside)", out_path);
            return -1;
        }
        for (int i = 1; i < 1000 && !aside[0]; i++) {
            snprintf(aside, sizeof aside, "%s.old-%d", out_path, i);
            if (lstat(aside, &st) == 0)
                aside[0] = 0;
        }
        if (!aside[0] || rename(out_path, aside) < 0)
            return ms_fail(err, errlen, "can't move aside", out_path);
    }
    if (rename(m->tmp, out_path) < 0) {
        int e = errno;
        if (aside[0])
            rename(aside, out_path);
        errno = e;
        return ms_fail(err, errlen, "can't make", out_path);
    }
    free(m->tmp);
    m->tmp = NULL;
    close(m->dirfd);
    m->dirfd = -1;
    m->made = 0;
    pnp_sync_dir(out_path);
    err[0] = 0;
    if (aside[0])
        snprintf(err, errlen, "the folder that was already called %s is now %s", out_path, aside);
    return 0;
}

/* A drop key whose time is over (window + grace) is destroyed, not used: -1 with err then (and the key destroyed if
 * it wasn't already), else 0. first, last: the key's window. */
static int drop_live(const char *pkg_path, const char *bkey_path, const struct rm_bkey *k, uint32_t idx,
                     int32_t *first, int32_t *last, char *err, size_t errlen)
{
    rm_drop_window(k->start, k->days, idx, first, last);
    char day[16];
    grp_day_str(*last, day);
    if (grp_today(0) <= *last + (int32_t)k->grace)
        return 0;
    uint8_t st0 = 1;
    int kf = open(bkey_path, O_RDONLY | O_CLOEXEC);
    if (kf >= 0) {
        if (pread_full(kf, &st0, 1, bkey_slots_at(k->count, k->prot) - k->count + idx) < 0)
            st0 = 1;
        close(kf);
    }
    char e2[512] = "";
    if (st0 == 0 && rm_bkey_destroy(bkey_path, k, idx, e2, sizeof e2) < 0) {
        snprintf(err, errlen, "%s: drop key %u's time is over (its window ended %s, kept %u days after), but it "
                 "couldn't be destroyed: %s", pkg_path, (unsigned)idx + 1, day, (unsigned)k->grace, e2);
        return -1;
    }
    snprintf(err, errlen, "%s: drop key %u's time is over (its window ended %s, kept %u days after): %s", pkg_path,
             (unsigned)idx + 1, day, (unsigned)k->grace,
             st0 == 0 ? "it has now been destroyed, and the package can't be read"
                      : "it was destroyed, and the package can't be read");
    return -1;
}

/* ---- packages (PNPRE003): one layout for paired and drop packages, the sender sealed inside, two layers ----
 *
 * The KEMs' secrets are split between two layers, one encrypting inside the other (rlayer.c, docs/remote.md "Two
 * layers"): inner FrodoKEM + ML-KEM (SHAKE256 combiner, ChaCha20, the one-time MAC), outer Classic McEliece +
 * sntrup1277 + ECDH P-384 (keyed-BLAKE2b combiner, BLAKE2b keystream, keyed BLAKE2b tags). Each layer runs in
 * processes of its own, started before anything secret existed here (rlayer.h), and its keys never come back: this
 * side reads and writes the files, signs and checks signatures, and passes chunks through the two layers, one
 * package at a time (rl_package ... rl_end). Ctrl-C is checked between calls, never inside one, so the pipes stay in
 * step. */

/* an RL_* result from a layer, or -1: err already says why; this adds what was or wasn't done */
static int layer_failed(int r, const char *pkg_path, const char *what, char *err, size_t errlen)
{
    char e2[600];
    snprintf(e2, sizeof e2, "%s", err);
    if (r == RL_BADTAG)
        snprintf(err, errlen, "%s: the integrity check%s failed (damaged, or not made with this bundle); nothing was "
                 "decrypted and the key was kept", pkg_path, what);
    else if (pkg_path)
        snprintf(err, errlen, "%s: %s", pkg_path, e2);
    return -1;
}

/* the sealed header's first RM_SENDER bytes: kind, the sender's public keys and label */
static void sender_put(uint8_t *b, int kind, const struct rm_id *id)
{
    memset(b, 0, RM_SENDER);
    b[0] = (uint8_t)kind;
    rm_pub_put(b + 1, &id->pub);
    size_t ll = strlen(id->label);
    b[1 + RM_PUB_LEN] = (uint8_t)ll;
    memcpy(b + 2 + RM_PUB_LEN, id->label, ll);
}

static int sender_parse(const uint8_t *b, int *kind, struct rm_id *id, char *err, size_t errlen)
{
    const uint8_t *l = b + 1 + RM_PUB_LEN;
    memset(id, 0, sizeof *id);
    if ((b[0] != RM_KIND_FILE && b[0] != RM_KIND_FILES) || l[0] == 0 || l[0] > RM_LABEL_MAX ||
        memchr(l + 1, 0, l[0])) {
        snprintf(err, errlen, "damaged package (its sealed header's kind or sender's name)");
        return -1;
    }
    for (size_t i = 1u + l[0]; i < 1u + RM_LABEL_MAX; i++)
        if (l[i]) {
            snprintf(err, errlen, "damaged package (its sealed header's sender's name)");
            return -1;
        }
    if (rm_pub_get(&id->pub, b + 1) < 0) {
        snprintf(err, errlen, "damaged package (its sealed header's sender's P-384 key isn't a point on the curve)");
        return -1;
    }
    *kind = b[0];
    memcpy(id->label, l + 1, l[0]);
    return 0;
}

/* the container size for len bytes of contents: size when given, else the smallest power of two with room; 0 with
 * err when they don't fit */
static uint64_t fit(uint64_t len, uint64_t size, const char *const *in_paths, int nin, char *err, size_t errlen)
{
    uint64_t n = size ? size : auto_size(len);
    if (n < len + RM_ROOM || n > RM_PKG_MAX_N) {
        snprintf(err, errlen, "%s%s fit: a remote package holds at most n - %d bytes, n at most 256 GiB",
                 nin > 1 ? "the files" : in_paths[0], nin > 1 ? " don't" : " doesn't", RM_ROOM);
        return 0;
    }
    return n;
}

uint64_t rm_env_size(const char *const *in_paths, int nin, uint32_t reply_keys, uint64_t size, char *err,
                     size_t errlen)
{
    int fds[RM_FILES_MAX];
    uint64_t sizes[RM_FILES_MAX], len = 0;
    uint8_t *list = NULL;
    size_t llen = 0;
    for (int i = 0; i < RM_FILES_MAX; i++)
        fds[i] = -1;
    int ok = inputs_open(in_paths, nin, fds, sizes, &list, &llen, &len, err, errlen) == 0;
    for (int i = 0; i < RM_FILES_MAX && i < nin; i++)
        if (fds[i] >= 0)
            close(fds[i]);
    free(list);
    if (!ok)
        return 0;
    len += 8 + (reply_keys ? bundle_size(reply_keys) : 0); /* as rm_env_encrypt counts them */
    return fit(len, size, in_paths, nin, err, errlen);
}

int rm_env_encrypt(const char *const *in_paths, int nin, const char *out_path, const char *bundle_path,
                   const struct rm_bundle *b, uint32_t idx, const struct rm_id *sender, const char *reply_path,
                   uint64_t size, int force, struct pnp_rng *rng, char *err, size_t errlen)
{
    int bfd = -1, out_open = 0, ret = -1, rfd = -1;
    uint64_t rlen = 0, len = 0;
    uint8_t pre[8];
    int fds[RM_FILES_MAX];
    uint64_t sizes[RM_FILES_MAX];
    uint8_t *list = NULL;
    size_t llen = 0;
    for (int i = 0; i < RM_FILES_MAX; i++)
        fds[i] = -1;
    struct pnp_out o;
    struct rl_pair *lp = rl_get();
    uint8_t *pk = malloc(RM_SET_PUB), *buf = malloc(CHUNK), *buf2 = malloc(CHUNK), *sealed = malloc(RM_SEALED);
    uint8_t *s1 = malloc(RM_SEALED + RL_TAG), *s2 = malloc(RM_SEALED + RL_TAG), *hdr = malloc(RM_PKG_HDR);
    uint8_t tail[RL_BIND_LEN], d[RM_DG], tags[RM_CTAGS], stags[RM_STAG], octs[RL_OCT];
    struct rm_dg hs;
    if (!pk || !buf || !buf2 || !sealed || !s1 || !s2 || !hdr) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (!sender->has_sk || idx >= b->count) {
        snprintf(err, errlen, "a package needs a key in the bundle, and a private identity to sign with");
        goto out;
    }
    if (inputs_open(in_paths, nin, fds, sizes, &list, &llen, &len, err, errlen) < 0)
        goto out;
    if (reply_path) {
        struct stat st;
        rfd = open(reply_path, O_RDONLY | O_CLOEXEC);
        if (rfd < 0 || fstat(rfd, &st) < 0) {
            fail(err, errlen, "can't open", reply_path);
            goto out;
        }
        rlen = (uint64_t)st.st_size;
    }
    put64(pre, rlen);
    len += 8 + rlen;
    uint64_t n = fit(len, size, in_paths, nin, err, errlen);
    if (!n)
        goto out;
    struct src src = {nin, 0, fds, sizes, in_paths, sizes[0], list, llen, 0, pre, sizeof pre, 0, rfd, rlen};
    /* the key set */
    bfd = open(bundle_path, O_RDONLY | O_CLOEXEC);
    if (bfd < 0 || pread_full(bfd, pk, RM_SET_PUB, RM_BUNDLE_HDR + (uint64_t)idx * RM_SET_PUB) < 0) {
        fail(err, errlen, "can't read the bundle", bundle_path);
        goto out;
    }
    /* pkh, then the recipient's sntrup1277 and P-384 keys: what the combiners bind (rlayer.h RL_BIND) */
    pnp_sha3_256(tail, pk + RM_SET_MCE, PNP_MCE_PK);
    pnp_sha3_256(tail + 32, pk + RM_SET_FR, PNP_FRODO_PK);
    pnp_sha3_256(tail + 64, pk + RM_SET_ML, PNP_MLKEM_PK);
    pnp_sha3_256(tail + 96, pk + RM_SET_HQ, PNP_HQC_PK);
    memcpy(tail + RM_PKH, pk + RM_SET_NT, PNP_SNTRUP1277_PK + PNP_P384_PK);
    /* the clear header, with the encapsulations: each layer's, made in its own process */
    memset(hdr, 0, RM_PKG_HDR);
    memcpy(hdr, RM_MAGIC_ENV, RM_MAGIC_LEN);
    memcpy(hdr + 8, b->id, RM_ID_LEN);
    put32(hdr + 24, idx);
    (void)rng; /* the layers have the sources: opened before they were started, and inherited */
    if (!rl_has_rng(lp)) {
        snprintf(err, errlen, lp ? "the layer processes were started without random sources (a bug in pnp)"
                                 : "the layer processes have stopped: restart pnp");
        goto out;
    }
    if (rl_package(lp, err, errlen) < 0)
        goto out;
#ifdef PNP_TEST
    rl_probe(lp);
    if (getenv("PNP_TEST_LAYER_SCAN"))
        rl_scan(lp, "start");
#endif
    /* inner: FrodoKEM's, ML-KEM's and HQC's keys in, their ciphertexts out (the clear header holds them in that
     * order); outer: McEliece's key, then sntrup1277's and P-384's, in; McEliece's ciphertext || sntrup1277's || the
     * ephemeral P-384 key out (the clear header has the inner ones between McEliece's and the rest) */
    int r = rl_call(lp, RL_INNER, RL_ENCAPS, pk + RM_SET_FR, RL_IPK, NULL, 0, hdr + RM_H_FR, RL_ICT, NULL, err,
                    errlen);
    if (r == 0)
        r = rl_call(lp, RL_OUTER, RL_ENCAPS, pk + RM_SET_MCE, PNP_MCE_PK, pk + RM_SET_NT,
                    PNP_SNTRUP1277_PK + PNP_P384_PK, octs, sizeof octs, NULL, err, errlen);
    if (r == RL_BADPOINT)
        snprintf(err, errlen, "the bundle's P-384 key for key %u isn't a point on the curve", (unsigned)idx + 1);
    if (r != 0)
        goto out;
    memcpy(hdr + RM_H_MCE, octs, PNP_MCE_CT);
    memcpy(hdr + RM_H_NT, octs + PNP_MCE_CT, PNP_SNTRUP1277_CT + PNP_P384_PK);
    put64(hdr + RM_PKG_HDR - 8, n);
    for (int l = 0; l < 2; l++)
        if (rl_call(lp, l, RL_BIND, hdr, RM_PKG_HDR, tail, sizeof tail, NULL, 0, NULL, err, errlen) != 0)
            goto out;
    /* write: the clear header, a gap for the sealed header and its tags (filled once the container is signed), the
     * container through both layers (inner first), hashed as written (the recipient checks the signature over what
     * is on disk before decrypting anything) */
    sender_put(sealed, nin > 1 ? RM_KIND_FILES : RM_KIND_FILE, sender);
#ifdef PNP_TEST
    if (getenv("PNP_TEST_WRONG_SIGNER")) /* test hook: the sender named isn't the one that signs */
        sealed[1] ^= 1;
#endif
    if (pnp_out_open(&o, out_path, 0644, err, errlen) < 0)
        goto out;
    out_open = 1;
    for (int l = 0; l < 2; l++)
        if (rl_call(lp, l, RL_BEGIN, NULL, 0, NULL, 0, NULL, 0, NULL, err, errlen) != 0)
            goto out;
    rm_dg_init(&hs);
    rm_dg_update(&hs, hdr, RM_PKG_HDR);
    rm_dg_update(&hs, sealed, RM_SENDER);
    memset(buf, 0, RM_SEALED + RM_STAG);
    if (pnp_write_all(o.fd, hdr, RM_PKG_HDR) < 0 || pnp_write_all(o.fd, buf, RM_SEALED + RM_STAG) < 0)
        goto werr;
    uint64_t body = n - RM_CTAGS, done = 0, copied = 0;
    while (done < body) {
        size_t m = body - done < CHUNK ? (size_t)(body - done) : CHUNK, p = 0;
        if (done == 0) {
            put64(buf, len);
            p = 8;
        }
        if (p < m && copied < len) {
            size_t want = m - p < len - copied ? m - p : (size_t)(len - copied);
            if (src_read(&src, buf + p, want, err, errlen) < 0)
                goto out;
            p += want, copied += want;
        }
        memset(buf + p, 0, m - p); /* padding */
        if (pnp_stop) { /* between calls, never inside one */
            snprintf(err, errlen, "interrupted");
            goto out;
        }
        if (rl_call(lp, RL_INNER, RL_ENC, buf, m, NULL, 0, buf2, CHUNK, NULL, err, errlen) != 0 ||
            rl_call(lp, RL_OUTER, RL_ENC, buf2, m, NULL, 0, buf, CHUNK, NULL, err, errlen) != 0)
            goto out;
        rm_dg_update(&hs, buf, m);
        if (pnp_write_all(o.fd, buf, m) < 0)
            goto werr;
        done += m;
    }
    /* sign D, seal the header through both layers (each tags its own encryption of it), then each layer's tag over
     * clear header || its encryption of the container || its encryption of the sealed header */
    rm_dg_final(&hs, d);
    if (rm_csign(sealed + RM_SENDER, CTX_PKG, d, sender, rng, err, errlen) < 0)
        goto out;
    if (rl_call(lp, RL_INNER, RL_SEAL, sealed, RM_SEALED, NULL, 0, s1, RM_SEALED + RL_TAG, NULL, err, errlen) ||
        rl_call(lp, RL_OUTER, RL_SEAL, s1, RM_SEALED, NULL, 0, s2, RM_SEALED + RL_TAG, NULL, err, errlen) ||
        rl_call(lp, RL_INNER, RL_FINAL, NULL, 0, NULL, 0, tags, RL_TAG, NULL, err, errlen) ||
        rl_call(lp, RL_OUTER, RL_FINAL, NULL, 0, NULL, 0, tags + RL_TAG, RL_TAG, NULL, err, errlen))
        goto out;
    memcpy(stags, s1 + RM_SEALED, RL_TAG);
    memcpy(stags + RL_TAG, s2 + RM_SEALED, RL_TAG);
    if (pnp_write_all(o.fd, tags, sizeof tags) < 0 ||
        pwrite(o.fd, s2, RM_SEALED, (off_t)RM_PKG_HDR) != (ssize_t)RM_SEALED ||
        pwrite(o.fd, stags, RM_STAG, (off_t)(RM_PKG_HDR + RM_SEALED)) != (ssize_t)RM_STAG)
        goto werr;
#ifdef PNP_TEST
    if (getenv("PNP_TEST_LAYER_SCAN"))
        rl_scan(lp, "end");
#endif
    rl_end(lp);
    if (pnp_out_commit(&o, force, err, errlen) < 0)
        goto out;
    ret = 0;
    goto out;
werr:
    fail(err, errlen, "can't write", out_path);
out:
    rl_end(lp); /* every package ends its workers, whatever happened: each wipes its keys and exits */
    if (out_open)
        pnp_out_discard(&o);
    for (int i = 0; i < RM_FILES_MAX && i < (nin > 0 ? nin : 0); i++)
        if (fds[i] >= 0)
            close(fds[i]);
    if (bfd >= 0)
        close(bfd);
    if (rfd >= 0)
        close(rfd);
    if (buf)
        explicit_bzero(buf, CHUNK);
    if (buf2)
        explicit_bzero(buf2, CHUNK);
    if (sealed)
        explicit_bzero(sealed, RM_SEALED);
    free(list);
    free(pk);
    free(buf);
    free(buf2);
    free(sealed);
    free(s1);
    free(s2);
    free(hdr);
    return ret;
}

/* the start of a package's contents: R (8 bytes), then a reply bundle of R bytes, written to its part file */
struct rsink {
    int verify, ropen;
    uint8_t rb[8];
    size_t have;
    uint64_t rlen, rleft;
    struct pnp_out ro;
    const char *reply_path;
};

/* takes what it needs of d (k bytes): *used, how many. total: the contents' length. 0, or -1 with err. */
static int rs2_feed(struct rsink *s, const uint8_t *d, size_t k, uint64_t total, size_t *used, char *err,
                    size_t errlen)
{
    *used = 0;
    if (s->have < 8) {
        size_t take = k < 8 - s->have ? k : 8 - s->have;
        memcpy(s->rb + s->have, d, take);
        s->have += take, *used += take, d += take, k -= take;
        if (s->have < 8)
            return 0;
        s->rlen = get64(s->rb);
        if (s->rlen > total - 8 || s->rlen > RM_REPLY_MAX ||
            (s->rlen && s->rlen < RM_BUNDLE_HDR + RM_SET_PUB + RM_CSIG)) {
            snprintf(err, errlen, "damaged package (the reply bundle's length)");
            return -1;
        }
        s->rleft = s->rlen;
        if (s->rlen && !s->verify) {
            if (!s->reply_path) {
                snprintf(err, errlen, "the package holds a reply bundle, but there's nowhere to put it");
                return -1;
            }
            if (pnp_out_open(&s->ro, s->reply_path, 0644, err, errlen) < 0)
                return -1;
            s->ropen = 1;
        }
    }
    size_t w = k < s->rleft ? k : (size_t)s->rleft;
    if (w && s->ropen && pnp_write_all(s->ro.fd, d, w) < 0)
        return fail(err, errlen, "can't write", s->reply_path);
    s->rleft -= w, *used += w;
    return 0;
}

/* One read of the encrypted container, from the package, through both layers (outer first): the digests d of clear
 * header || sealed header bytes 0-161 || the container as it is on disk, and each layer's tag, checked against tags
 * (inner, then outer). With sink (pass 2) each chunk is decrypted by both and handed to sink(ctx, plain, m, offset);
 * without (pass 1) the inner layer only checks. 0, 1 if a tag doesn't match, or -1 with err. */
typedef int (*env_sink)(void *ctx, const uint8_t *plain, size_t m, uint64_t off, char *err, size_t errlen);
static int env_pass(int fd, const char *pkg_path, uint64_t n, const uint8_t hdr[RM_PKG_HDR],
                    const uint8_t *sealed_plain, struct rl_pair *lp, const uint8_t tags[RM_CTAGS], uint8_t *buf,
                    uint8_t *buf2, env_sink sink, void *ctx, uint8_t d[RM_DG], char *err, size_t errlen)
{
    struct rm_dg hs;
    int ret = -1, r;
    for (int l = 0; l < 2; l++)
        if (rl_call(lp, l, RL_BEGIN, NULL, 0, NULL, 0, NULL, 0, NULL, err, errlen) != 0)
            return layer_failed(-1, pkg_path, "", err, errlen);
    rm_dg_init(&hs);
    rm_dg_update(&hs, hdr, RM_PKG_HDR);
    rm_dg_update(&hs, sealed_plain, RM_SENDER);
    uint64_t body = n - RM_CTAGS, done = 0;
    while (done < body) {
        size_t m = body - done < CHUNK ? (size_t)(body - done) : CHUNK;
        if (pnp_stop) { /* between calls, never inside one */
            snprintf(err, errlen, "interrupted");
            goto out;
        }
        if (pread_full(fd, buf, m, RM_BODY + done) < 0) {
            fail(err, errlen, "can't read", pkg_path);
            goto out;
        }
        rm_dg_update(&hs, buf, m);
        if (rl_call(lp, RL_OUTER, RL_DEC, buf, m, NULL, 0, buf2, CHUNK, NULL, err, errlen) != 0 ||
            rl_call(lp, RL_INNER, sink ? RL_DEC : RL_MAC, buf2, m, NULL, 0, buf, CHUNK, NULL, err, errlen) != 0) {
            layer_failed(-1, pkg_path, "", err, errlen);
            goto out;
        }
        if (sink && sink(ctx, buf, m, done, err, errlen) < 0)
            goto out;
        done += m;
    }
    /* both tags are checked, whatever the first gives: the same work either way */
    int bad = 0;
    for (int l = 1; l >= 0; l--) {
        r = rl_call(lp, l, RL_FINAL, tags + RL_TAG * l, RL_TAG, NULL, 0, NULL, 0, NULL, err, errlen);
        if (r == RL_BADTAG)
            bad = 1;
        else if (r != 0) {
            layer_failed(-1, pkg_path, "", err, errlen);
            goto out;
        }
    }
    rm_dg_final(&hs, d);
    ret = bad;
out:
    if (ret < 0)
        explicit_bzero(&hs, sizeof hs);
    return ret;
}

/* pass 2's sink: the contents' length, then R and the reply bundle, then the file or files */
struct env_out {
    uint64_t n, len, written;
    int multi, verify;
    struct rsink rs;
    struct msink *ms;
    struct pnp_out *o;
    const char *out_path, *pkg_path;
};

static int env_sink_fn(void *ctx, const uint8_t *buf, size_t m, uint64_t off, char *err, size_t errlen)
{
    struct env_out *e = ctx;
    size_t start = 0;
    if (off == 0) {
        e->len = get64(buf);
        if (e->len > e->n - 24 || e->len < 8) {
            snprintf(err, errlen, "%s: damaged package (its contents' length)", e->pkg_path);
            return -1;
        }
        start = 8;
    }
    size_t w = e->written < e->len ? (size_t)(e->len - e->written < m - start ? e->len - e->written : m - start) : 0;
    const uint8_t *d = buf + start;
    e->written += w;
    if (e->rs.have < 8 || e->rs.rleft) {
        size_t used;
        if (rs2_feed(&e->rs, d, w, e->len, &used, err, errlen) < 0)
            return -1;
        d += used, w -= used;
    }
    if (!w)
        return 0;
    if (e->multi)
        return ms_feed(e->ms, d, w, e->len - 8 - e->rs.rlen, err, errlen);
    if (!e->verify && pnp_write_all(e->o->fd, d, w) < 0)
        return fail(err, errlen, "can't write", e->out_path);
    return 0;
}

int rm_env_decrypt(const char *pkg_path, const char *bkey_path, const uint8_t *key, const char *out_path, int force,
                   int verify, char **files, struct rm_env_info *ei, char *err, size_t errlen)
{
    struct msink ms = {verify, -1, -1, NULL, NULL, 0, {0, NULL, NULL, 0}, 0, 0, 0};
    struct env_out eo;
    memset(&eo, 0, sizeof eo);
    if (files)
        *files = NULL;
    int fd = -1, kfd = -1, out_open = 0, ret = -1, r;
    struct pnp_out o;
    struct rm_pkg p;
    struct rm_bkey k;
    struct rl_pair *lp = rl_get();
    /* the slot's private keys, and the outer layer's copy of two of them: memory no later fork would get
     * (fileio.h); test builds keep a marker for each key beside them (rlayer.h rl_test_mark) */
    uint8_t *slot = pnp_secret_alloc(RM_SLOT + 2 * RL_TAIL);
    uint8_t *osk = pnp_secret_alloc(RM_OSK + 3 * RL_TAIL);
    uint8_t *buf = malloc(CHUNK), *buf2 = malloc(CHUNK), *sealed = malloc(RM_SEALED);
    uint8_t *sealed_enc = malloc(RM_SEALED), *s1 = malloc(RM_SEALED), *hp = malloc(RM_PKG_HDR + RM_PKH);
    uint8_t *hdr = hp, d[RM_DG], d2[RM_DG], tags[RM_CTAGS], stags[RM_STAG], state;
    if (!slot || !buf || !buf2 || !sealed || !sealed_enc || !s1 || !hp || !osk) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (rm_pkg_peek(pkg_path, &p, err, errlen) < 0)
        goto out;
    /* the private bundle: paired or drop, and the slot */
    if (rm_bkey_read(bkey_path, &k, NULL, 0, err, errlen) < 0)
        goto out;
    if (memcmp(k.id, p.bundle_id, RM_ID_LEN) || p.idx >= k.count) {
        snprintf(err, errlen, "%s isn't the private bundle for %s", bkey_path, pkg_path);
        goto out;
    }
    ei->drop = k.drop;
    if (k.drop && drop_live(pkg_path, bkey_path, &k, p.idx, &ei->first, &ei->last, err, errlen) < 0)
        goto out;
    if (k.prot && !key) {
        snprintf(err, errlen, "%s is protected with a passphrase", bkey_path);
        goto out;
    }
    uint64_t base = bkey_slots_at(k.count, k.prot);
    /* a paired key is destroyed after use, through this same file and under its lock, held from reading the state
     * byte to destroying the slot (bkey_lock): so a pnp that can't write the bundle refuses now, before decrypting,
     * rather than finding out afterwards that the key stays */
    int destroy = !verify && !k.drop;
    kfd = open(bkey_path, (destroy ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (kfd < 0 && destroy) {
        int e = errno;
        snprintf(err, errlen, "%s can't be opened for writing (%s), so key %u couldn't be destroyed after use: "
                 "refused, nothing was decrypted and the key was kept (each key opens one package)", bkey_path,
                 strerror(e), (unsigned)p.idx + 1);
        goto out;
    }
    if (kfd < 0) {
        fail(err, errlen, "can't read", bkey_path);
        goto out;
    }
    if (bkey_lock(kfd, destroy ? LOCK_EX : LOCK_SH, bkey_path, ei->waiting, err, errlen) < 0)
        goto out;
    fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    if (pread_full(kfd, &state, 1, base - k.count + p.idx) < 0 ||
        pread_full(kfd, slot, RM_SLOT, base + (uint64_t)p.idx * RM_SLOT) < 0) {
        fail(err, errlen, "can't read", bkey_path);
        goto out;
    }
    /* a slot of zeros under an "unused" byte: a run that destroyed this key stopped before setting the byte
     * (bkey_destroy_fd's order). Such a slot is no key (a real one is all zeros with chance 2^(-8 x RM_SLOT)), so it is
     * refused with what happened, not taken for a damaged key, and the byte is set now when the file is writable */
    uint8_t any = 0;
    for (size_t i = 0; i < RM_SLOT; i++)
        any |= slot[i];
    if (state == 0 && !any) {
        uint8_t one = 1;
        if (destroy && pwrite(kfd, &one, 1, (off_t)(base - k.count + p.idx)) == 1)
            fsync(kfd);
        snprintf(err, errlen, "%s %u of this bundle was destroyed (its slot is all zeros: the run that destroyed it "
                 "stopped before marking it%s): the package can't be read", k.drop ? "drop key" : "key",
                 (unsigned)p.idx + 1, destroy ? ", which has now been done" : "");
        goto out;
    }
    if (fd < 0 || pread_full(fd, hdr, RM_PKG_HDR, 0) < 0 || pread_full(fd, sealed_enc, RM_SEALED, RM_PKG_HDR) < 0 ||
        pread_full(fd, stags, RM_STAG, RM_PKG_HDR + RM_SEALED) < 0 ||
        pread_full(fd, tags, RM_CTAGS, RM_BODY + p.n - RM_CTAGS) < 0) {
        fail(err, errlen, "can't read", pkg_path);
        goto out;
    }
    if (state != 0) {
        if (k.drop)
            snprintf(err, errlen, "drop key %u of this bundle was retired or destroyed: the package can't be read",
                     (unsigned)p.idx + 1);
        else
            snprintf(err, errlen, "key %u of this bundle was already used and destroyed: each key opens one package "
                     "(was the bundle given to two senders, or is this package a copy?)", (unsigned)p.idx + 1);
        goto out;
    }
#ifdef PNP_TEST
    rl_test_mark(RL_MK_FRODO, slot + RM_SLOT);
    rl_test_mark(RL_MK_MLKEM, slot + RM_SLOT + RL_TAIL);
    rl_test_mark(RL_MK_MCE, osk + RM_OSK);
    rl_test_mark(RL_MK_SNTRUP, osk + RM_OSK + RL_TAIL);
    rl_test_mark(RL_MK_P384, osk + RM_OSK + 2 * RL_TAIL);
#endif
    if (k.prot) { /* the stream is wiped as soon as the slot is decrypted */
        struct pnp_chacha20 cc;
        pnp_protect_stream(&cc, key, (int)p.idx + 1);
        pnp_chacha20_xor(&cc, slot, RM_SLOT);
        explicit_bzero(&cc, sizeof cc);
    }
    /* each layer gets its private keys, decapsulates and makes its key in its own process; the slot is wiped here
     * once they have them. hp: the clear header (already read into it), then pkh */
    memcpy(hp + RM_PKG_HDR, slot, RM_PKH);
    memcpy(osk, slot + RM_SLOT_MCE, PNP_MCE_SK);
    memcpy(osk + PNP_MCE_SK, slot + RM_SLOT_NT, PNP_SNTRUP1277_SK + PNP_P384_SK);
    if (rl_package(lp, err, errlen) < 0)
        goto out;
#ifdef PNP_TEST
    rl_probe(lp);
    if (getenv("PNP_TEST_LAYER_SCAN"))
        rl_scan(lp, "start");
#endif
    r = rl_call(lp, RL_INNER, RL_DECAPS, slot + RM_SLOT_FR, RM_ISK, hp, RM_PKG_HDR + RM_PKH, NULL, 0, NULL, err,
                errlen);
    if (r == 0)
        r = rl_call(lp, RL_OUTER, RL_DECAPS, osk, RM_OSK, hp, RM_PKG_HDR + RM_PKH, NULL, 0, NULL, err, errlen);
    explicit_bzero(slot, RM_SLOT);
    explicit_bzero(osk, RM_OSK);
    if (r == RL_BADKEY) {
        snprintf(err, errlen, "%s: the key is damaged (or the passphrase was wrong)", bkey_path);
        goto out;
    }
    if (r == RL_BADPOINT) {
        snprintf(err, errlen, "%s: its ephemeral P-384 key isn't a point on the curve: refused; nothing was "
                 "decrypted and the key was kept", pkg_path);
        goto out;
    }
    if (r == RL_UNUSABLE) {
        snprintf(err, errlen, "%s: unusable key (chance 2^-125)", pkg_path);
        goto out;
    }
    if (r != 0) {
        layer_failed(r, pkg_path, "", err, errlen);
        goto out;
    }
    /* the sealed header's own tags, outer then inner, before a byte of it is read: whatever was changed in it gives
     * this one error (the stream ciphers are malleable, so without the tags each change would give its own error,
     * and the errors would tell an attacker the sender's name byte by byte) */
    r = rl_call(lp, RL_OUTER, RL_UNSEAL, sealed_enc, RM_SEALED, stags + RL_TAG, RL_TAG, s1, RM_SEALED, NULL, err,
                errlen);
    if (r == 0)
        r = rl_call(lp, RL_INNER, RL_UNSEAL, s1, RM_SEALED, stags, RL_TAG, sealed, RM_SEALED, NULL, err, errlen);
    if (r == RL_BADTAG) {
        snprintf(err, errlen, "%s: the integrity check of its sealed header failed (damaged, or not made with this "
                 "bundle); nothing was decrypted and the key was kept", pkg_path);
        goto out;
    }
    if (r != 0) {
        layer_failed(r, pkg_path, "", err, errlen);
        goto out;
    }
    /* the sealed header: who claims to have sent it. A paired bundle's package must come from the identity the
     * bundle was made for, or nothing more is read. Nothing it says is shown before its signature checks out. */
    int kind;
    if (sender_parse(sealed, &kind, &ei->sender, err, errlen) < 0) {
        char e2[256];
        snprintf(e2, sizeof e2, "%s", err);
        snprintf(err, errlen, "%s: %s; nothing was decrypted and the key was kept", pkg_path, e2);
        goto out;
    }
    if (!k.drop) {
        uint8_t fp[RM_FP_LEN];
        rm_id_fp(&ei->sender, fp);
        if (memcmp(fp, k.for_fp, RM_FP_LEN)) {
            snprintf(err, errlen, "%s isn't signed by the identity its bundle was made for; nothing was decrypted "
                     "and the key was kept", pkg_path);
            goto out;
        }
    }
    /* pass 1: both tags, then the signature, over the container: nothing is decrypted yet */
    r = env_pass(fd, pkg_path, p.n, hdr, sealed, lp, tags, buf, buf2, NULL, NULL, d, err, errlen);
    if (r < 0)
        goto out;
    if (r) {
        snprintf(err, errlen, "%s: the integrity check failed (damaged, or not made with this bundle); nothing was "
                 "decrypted and the key was kept", pkg_path);
        goto out;
    }
    if (!rm_cverify(sealed + RM_SENDER, CTX_PKG, d, &ei->sender.pub)) {
        snprintf(err, errlen, "%s: the signature in its sealed header doesn't match the sender it names (forged or "
                 "damaged); nothing was decrypted and the key was kept", pkg_path);
        goto out;
    }
    /* pass 2: decrypt into part files; placed only if the bytes read are the bytes checked */
    eo.n = p.n, eo.multi = kind == RM_KIND_FILES, eo.verify = verify, eo.out_path = out_path, eo.pkg_path = pkg_path;
    eo.rs.verify = verify, eo.rs.reply_path = ei->reply_path, eo.ms = &ms, eo.o = &o;
    ei->multi = eo.multi;
    if (eo.multi) {
        ms.list = malloc(RM_LIST_MAX);
        if (!ms.list) {
            snprintf(err, errlen, "out of memory");
            goto out;
        }
        if (!verify) { /* the hidden folder, beside where the output goes */
            char *dir = strdup(out_path), *slash = dir ? strrchr(dir, '/') : NULL;
            const char *bn = slash ? slash + 1 : out_path;
            if (dir && slash)
                *slash = 0;
            if (!dir || asprintf(&ms.tmp, "%s/.%s.pnp-part.XXXXXX", slash ? (*dir ? dir : "/") : ".", bn) < 0 ||
                !mkdtemp(ms.tmp)) {
                free(dir);
                free(ms.tmp);
                ms.tmp = NULL;
                fail(err, errlen, "can't make a folder beside", out_path);
                goto out;
            }
            free(dir);
            ms.dirfd = open(ms.tmp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (ms.dirfd < 0) {
                fail(err, errlen, "can't open", ms.tmp);
                goto out;
            }
        }
    } else if (!verify) {
        if (pnp_out_open(&o, out_path, 0600, err, errlen) < 0)
            goto out;
        out_open = 1;
    }
    r = env_pass(fd, pkg_path, p.n, hdr, sealed, lp, tags, buf, buf2, env_sink_fn, &eo, d2, err, errlen);
    if (r < 0)
        goto out;
    if (r || memcmp(d, d2, sizeof d)) {
        snprintf(err, errlen, "%s changed while it was being decrypted; nothing was written and the key was kept",
                 pkg_path);
        goto out;
    }
#ifdef PNP_TEST
    if (getenv("PNP_TEST_LAYER_SCAN"))
        rl_scan(lp, "end");
#endif
    rl_end(lp);
    if (eo.rs.have < 8 || eo.rs.rleft) {
        snprintf(err, errlen, "%s: damaged package (its reply bundle is cut short)", pkg_path);
        goto out;
    }
    ei->has_reply = eo.rs.rlen != 0;
    char warn[1600] = "";
    if (eo.multi) {
        if (!ms.l.count) {
            snprintf(err, errlen, "%s: damaged package (its list of files is missing)", pkg_path);
            goto out;
        }
        if (verify) {
            if (ms_next(&ms, err, errlen) < 0)
                goto out;
            if (ms.cur != ms.l.count) {
                snprintf(err, errlen, "damaged package: fewer bytes than its list of files holds");
                goto out;
            }
        } else {
            if (ms_commit(&ms, out_path, force, err, errlen) < 0)
                goto out;
            snprintf(warn, sizeof warn, "%s", err);
        }
        if (files) { /* the names, one per line, for the caller to show */
            size_t tot = 1;
            for (uint32_t i = 0; i < ms.l.count; i++)
                tot += strlen(ms.l.names[i]) + 1;
            if ((*files = malloc(tot)) != NULL) {
                char *q = *files;
                for (uint32_t i = 0; i < ms.l.count; i++)
                    q += sprintf(q, "%s\n", ms.l.names[i]);
            }
        }
    } else if (!verify) {
        if (pnp_out_commit(&o, force, err, errlen) < 0)
            goto out;
        pnp_sync_dir(out_path);
    }
    if (!verify) { /* the side files: a drop sender's public identity, and the reply bundle */
        char e2[1024] = "";
        if ((k.drop && ei->sender_path && rm_id_write_pub(&ei->sender, ei->sender_path, force, e2, sizeof e2) < 0) ||
            (eo.rs.ropen && pnp_out_commit(&eo.rs.ro, force, e2, sizeof e2) < 0))
            snprintf(warn + strlen(warn), sizeof warn - strlen(warn), "%sdecrypted, but a side file couldn't be "
                     "written: %s", warn[0] ? "; " : "", e2);
    }
    ret = 0;
    snprintf(err, errlen, "%s", warn);
    /* the output is in place: a key that can't be destroyed now doesn't undo that (the plaintext is kept), but the
     * caller is told, as a security warning, through key_kept */
    if (destroy) {
        int dr = bkey_destroy_fd(kfd, &k, p.idx);
        ei->key_kept = dr == -1 ? 1 : dr == -2 ? 2 : 0;
    }
out:
    rl_end(lp); /* every package ends its workers, whatever happened: each wipes its keys and exits */
    if (out_open)
        pnp_out_discard(&o);
    if (eo.rs.ropen)
        pnp_out_discard(&eo.rs.ro);
    ms_discard(&ms);
    rm_list_free(&ms.l);
    free(ms.list);
    if (fd >= 0)
        close(fd);
    if (kfd >= 0)
        close(kfd);
    pnp_secret_free(slot, RM_SLOT + 2 * RL_TAIL);
    pnp_secret_free(osk, RM_OSK + 3 * RL_TAIL);
    if (buf)
        explicit_bzero(buf, CHUNK);
    if (buf2)
        explicit_bzero(buf2, CHUNK);
    if (sealed)
        explicit_bzero(sealed, RM_SEALED);
    if (s1)
        explicit_bzero(s1, RM_SEALED);
    free(buf);
    free(buf2);
    free(sealed);
    free(sealed_enc);
    free(s1);
    free(hp);
    return ret;
}
