/* PNP Remote: identities, bundles and packages (remote.h), v1 and v2. Computationally secure only.
 *
 * v1, described here (v2's combiner, sealed header and composite signatures are described at their code, at the
 * end of this file, and in docs/remote-format.md). The key combiner: (cipher key 32 || MAC key 32 || tag pad 16) = SHAKE256("PNP Remote v1" || ss_McEliece ||
 * ss_FrodoKEM || ss_ML-KEM || the package header (bundle ID, index, all three ciphertexts, n) || SHA3-256 of each
 * public key). Every secret and every ciphertext and key goes in, so recovering it needs all three KEMs broken.
 * The body is ChaCha20 (nonce 0: each key encrypts one package), encrypt-then-MAC with pnp's Wegman-Carter MAC
 * (mac.c) over header || ciphertext, its tag XORed with the tag pad. The sender signs SHA3-512 of everything
 * before the signature with SLH-DSA; the bundle's owner signs the bundle the same way.
 *
 * Drop packages (remote.h) use the same combiner and cipher, but the sender's public key travels inside the
 * encryption: the sender signs SHA3-512(header || the decrypted container) and the signature is encrypted after the
 * container, under the MAC. Signing the header (bundle ID, key index and all three ciphertexts) ties the signature
 * to this one package, so the recipient can't re-encrypt the signed contents to someone else as if sent to them. */
#define _GNU_SOURCE
#include "remote.h"

#include "chacha20.h"
#include "fileio.h"
#include "group.h"
#include "keccak.h"
#include "mac.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHUNK ((size_t)1 << 20)
static const char CTX_BUNDLE[] = "PNP Remote bundle v1";
static const char CTX_PKG[] = "PNP Remote package v1";
static const char CTX_DROP_BUNDLE[] = "PNP Remote drop bundle v1";
static const char CTX_DROP_PKG[] = "PNP Remote drop package v1";
static const char CTX_BUNDLE2[] = "PNP Remote bundle v2";
static const char CTX_DROP_BUNDLE2[] = "PNP Remote drop bundle v2";
static const char CTX_PKG2[] = "PNP Remote package v2";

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

void rm_fingerprint(const uint8_t pk[PNP_SLH_PK], uint8_t fp[RM_FP_LEN])
{
    static const char dom[] = "PNP identity v1";
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, dom, sizeof dom - 1);
    pnp_keccak_absorb(&s, pk, PNP_SLH_PK);
    pnp_keccak_squeeze(&s, fp, RM_FP_LEN);
    pnp_keccak_wipe(&s);
}

void rm_fp_str(const uint8_t fp[RM_FP_LEN], char out[80])
{
    char *p = out;
    for (int i = 0; i < RM_FP_LEN; i += 2)
        p += sprintf(p, "%s%02x%02x", i ? " " : "", fp[i], fp[i + 1]);
}

void rm_fingerprint2(const uint8_t pk[PNP_SLH_PK], const uint8_t ed_pk[PNP_ED_PK], uint8_t fp[RM_FP_LEN])
{
    static const char dom[] = "PNP identity v2";
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, dom, sizeof dom - 1);
    pnp_keccak_absorb(&s, pk, PNP_SLH_PK);
    pnp_keccak_absorb(&s, ed_pk, PNP_ED_PK);
    pnp_keccak_squeeze(&s, fp, RM_FP_LEN);
    pnp_keccak_wipe(&s);
}

void rm_id_fp(const struct rm_id *id, uint8_t fp[RM_FP_LEN])
{
    if (id->ver == 2)
        rm_fingerprint2(id->pk, id->ed_pk, fp);
    else
        rm_fingerprint(id->pk, fp);
}

/* ---- identities ---- */

int rm_id_new(struct rm_id *id, const char *label, int ver, struct pnp_rng *rng, char *err, size_t errlen)
{
    size_t ll = strlen(label);
    if (ll == 0 || ll > RM_LABEL_MAX) {
        snprintf(err, errlen, "a name of 1 to %d bytes is needed", RM_LABEL_MAX);
        return -1;
    }
    memset(id, 0, sizeof *id);
    memcpy(id->label, label, ll);
    id->created = grp_today(0);
    id->ver = ver == 2 ? 2 : 1;
    uint8_t seeds[3 * PNP_SLH_N];
    if (pnp_rng_fill(rng, seeds, sizeof seeds, err, errlen) < 0)
        return -1;
    pnp_slh_keygen(id->pk, id->sk, seeds);
    explicit_bzero(seeds, sizeof seeds);
    if (id->ver == 2) { /* its own bytes: never derived from the SLH-DSA key (todo: independent keys) */
        if (pnp_rng_fill(rng, id->ed_sk, PNP_ED_SEED, err, errlen) < 0) {
            explicit_bzero(id, sizeof *id);
            return -1;
        }
        pnp_ed25519_pub(id->ed_pk, id->ed_sk);
    }
    id->has_sk = 1;
    return 0;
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

size_t rm_id_pub_len(const struct rm_id *id) { return id->ver == 2 ? RM_ID_PUB2_LEN : RM_ID_PUB_LEN; }

void rm_id_pub_bytes(const struct rm_id *id, uint8_t buf[RM_ID_PUB2_LEN])
{
    memcpy(buf, id->ver == 2 ? RM_MAGIC_ID_PUB2 : RM_MAGIC_ID_PUB, RM_MAGIC_LEN);
    id_meta(buf + RM_MAGIC_LEN, id);
    memcpy(buf + RM_ID_META, id->pk, PNP_SLH_PK);
    if (id->ver == 2)
        memcpy(buf + RM_ID_META + PNP_SLH_PK, id->ed_pk, PNP_ED_PK);
}

int rm_id_write_pub(const struct rm_id *id, const char *path, int force, char *err, size_t errlen)
{
    uint8_t buf[RM_ID_PUB2_LEN];
    rm_id_pub_bytes(id, buf);
    return write_file(path, buf, rm_id_pub_len(id), 0644, force, err, errlen);
}

int rm_id_write_priv(const struct rm_id *id, const char *path, const struct pnp_protect *pp, const uint8_t *key,
                     int force, char *err, size_t errlen)
{
    uint8_t buf[RM_ID_PRIV2_P_LEN];
    size_t off = RM_MAGIC_LEN, n;
    int v2 = id->ver == 2;
    memcpy(buf, pp ? (v2 ? RM_MAGIC_ID_PRIV_P2 : RM_MAGIC_ID_PRIV_P) : v2 ? RM_MAGIC_ID_PRIV2 : RM_MAGIC_ID_PRIV,
           RM_MAGIC_LEN);
    if (pp) {
        pnp_protect_encode(pp, buf + off);
        off += PNP_PROTECT_LEN;
    }
    id_meta(buf + off, id);
    memcpy(buf + off + RM_ID_META - RM_MAGIC_LEN, id->sk, PNP_SLH_SK);
    if (v2)
        memcpy(buf + off + RM_ID_META - RM_MAGIC_LEN + PNP_SLH_SK, id->ed_sk, PNP_ED_SEED);
    n = off + (v2 ? RM_ID_PRIV2_LEN : RM_ID_PRIV_LEN) - RM_MAGIC_LEN;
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
static int id_fill(struct rm_id *id, const uint8_t *m, int ver, int priv, const char *path, char *err,
                   size_t errlen)
{
    id->created = (int32_t)get32(m);
    id->ver = ver;
    /* a NUL inside the name would make the name shown (and matched) shorter than the one stored, even empty */
    if (m[4] == 0 || m[4] > RM_LABEL_MAX || memchr(m + 5, 0, m[4])) {
        snprintf(err, errlen, "%s: damaged identity (name length)", path);
        return -1;
    }
    memcpy(id->label, m + 5, m[4]);
    const uint8_t *k = m + 5 + RM_LABEL_MAX;
    if (priv) {
        memcpy(id->sk, k, PNP_SLH_SK);
        memcpy(id->pk, k + 2 * PNP_SLH_N, PNP_SLH_PK); /* SK.seed || SK.prf || PK.seed || PK.root */
        if (ver == 2) {
            memcpy(id->ed_sk, k + PNP_SLH_SK, PNP_ED_SEED);
            pnp_ed25519_pub(id->ed_pk, id->ed_sk);
        }
        id->has_sk = 1;
    } else {
        memcpy(id->pk, k, PNP_SLH_PK);
        if (ver == 2)
            memcpy(id->ed_pk, k + PNP_SLH_PK, PNP_ED_PK);
    }
    return 0;
}

int rm_id_read(struct rm_id *id, const char *path, rm_unlock_fn unlock, char *err, size_t errlen)
{
    uint8_t buf[RM_ID_PRIV2_P_LEN + 1];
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
    int ver, priv, locked = 0;
    if (!memcmp(buf, RM_MAGIC_ID_PUB, RM_MAGIC_LEN) && n == RM_ID_PUB_LEN)
        ver = 1, priv = 0;
    else if (!memcmp(buf, RM_MAGIC_ID_PRIV, RM_MAGIC_LEN) && n == RM_ID_PRIV_LEN)
        ver = 1, priv = 1;
    else if (!memcmp(buf, RM_MAGIC_ID_PRIV_P, RM_MAGIC_LEN) && n == RM_ID_PRIV_P_LEN)
        ver = 1, priv = 1, locked = 1;
    else if (!memcmp(buf, RM_MAGIC_ID_PUB2, RM_MAGIC_LEN) && n == RM_ID_PUB2_LEN)
        ver = 2, priv = 0;
    else if (!memcmp(buf, RM_MAGIC_ID_PRIV2, RM_MAGIC_LEN) && n == RM_ID_PRIV2_LEN)
        ver = 2, priv = 1;
    else if (!memcmp(buf, RM_MAGIC_ID_PRIV_P2, RM_MAGIC_LEN) && n == RM_ID_PRIV2_P_LEN)
        ver = 2, priv = 1, locked = 1;
    else {
        snprintf(err, errlen, "%s isn't a pnp identity (or is from a newer pnp)", path);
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
    int r = id_fill(id, buf + off, ver, priv, path, err, errlen);
    explicit_bzero(buf, sizeof buf);
    return r;
}

int rm_id_parse_pub(const uint8_t *buf, size_t n, struct rm_id *id, const char *what, char *err, size_t errlen)
{
    memset(id, 0, sizeof *id);
    int v1 = n == RM_ID_PUB_LEN && !memcmp(buf, RM_MAGIC_ID_PUB, RM_MAGIC_LEN);
    int v2 = n == RM_ID_PUB2_LEN && !memcmp(buf, RM_MAGIC_ID_PUB2, RM_MAGIC_LEN);
    if (!v1 && !v2) {
        snprintf(err, errlen, "%s isn't a pnp public identity (or is from a newer pnp)", what);
        return -1;
    }
    return id_fill(id, buf + RM_MAGIC_LEN, v2 ? 2 : 1, 0, what, err, errlen);
}

/* ---- composite signatures (v2) ---- */

static const char CTX_COMPOSITE[] = "PNP composite v2";

/* what Ed25519 signs: "PNP composite v2" || LEN8(ctx) || ctx || d */
static size_t ed_message(uint8_t *m, const char *ctx, const uint8_t d[64])
{
    size_t cl = strlen(ctx), n = sizeof CTX_COMPOSITE - 1;
    memcpy(m, CTX_COMPOSITE, n);
    m[n++] = (uint8_t)cl;
    memcpy(m + n, ctx, cl);
    n += cl;
    memcpy(m + n, d, 64);
    return n + 64;
}

int rm_csign(uint8_t sig[RM_CSIG], const char *ctx, const uint8_t d[64], const struct rm_id *id,
             struct pnp_rng *rng, char *err, size_t errlen)
{
    uint8_t m[sizeof CTX_COMPOSITE + 256 + 64], rnd[PNP_SLH_N];
    if (!id->has_sk || id->ver != 2 || strlen(ctx) > 255) {
        snprintf(err, errlen, "signing in Remote v2 needs a v2 private identity");
        return -1;
    }
    if (pnp_rng_fill(rng, rnd, sizeof rnd, err, errlen) < 0)
        return -1;
    size_t ml = ed_message(m, ctx, d);
    pnp_ed25519_sign(sig, m, ml, id->ed_sk);
    pnp_slh_sign(sig + PNP_ED_SIG, d, 64, (const uint8_t *)ctx, strlen(ctx), id->sk, rnd);
    explicit_bzero(rnd, sizeof rnd);
    return 0;
}

int rm_cverify(const uint8_t sig[RM_CSIG], const char *ctx, const uint8_t d[64], const uint8_t pk[PNP_SLH_PK],
               const uint8_t ed_pk[PNP_ED_PK])
{
    uint8_t m[sizeof CTX_COMPOSITE + 256 + 64];
    if (strlen(ctx) > 255)
        return 0;
    /* both, always: Ed25519 first because it's quick, but a failure of either refuses */
    size_t ml = ed_message(m, ctx, d);
    int ok = pnp_ed25519_verify(sig, m, ml, ed_pk);
    return ok && pnp_slh_verify(sig + PNP_ED_SIG, PNP_SLH_SIG, d, 64, (const uint8_t *)ctx, strlen(ctx), pk);
}

static const char CTX_UPGRADE[] = "PNP identity upgrade v2";

int rm_upgrade_make(uint8_t *out, const struct rm_id *v1, const struct rm_id *v2, struct pnp_rng *rng, char *err,
                    size_t errlen)
{
    uint8_t d[64];
    if (v1->ver != 1 || v2->ver != 2 || !v2->has_sk || memcmp(v1->pk, v2->pk, PNP_SLH_PK)) {
        snprintf(err, errlen, "an upgrade statement needs a v1 identity and the v2 identity that keeps its key");
        return -1;
    }
    memcpy(out, RM_MAGIC_UPGRADE, RM_MAGIC_LEN);
    rm_id_pub_bytes(v1, out + RM_MAGIC_LEN);
    rm_id_pub_bytes(v2, out + RM_MAGIC_LEN + RM_ID_PUB_LEN);
    size_t at = RM_MAGIC_LEN + RM_ID_PUB_LEN + RM_ID_PUB2_LEN;
    pnp_sha3_512(d, out, at);
    return rm_csign(out + at, CTX_UPGRADE, d, v2, rng, err, errlen);
}

int rm_upgrade_read(const uint8_t *b, size_t n, struct rm_id *v1, struct rm_id *v2, char *err, size_t errlen)
{
    uint8_t d[64];
    size_t at = RM_MAGIC_LEN + RM_ID_PUB_LEN + RM_ID_PUB2_LEN;
    if (n != RM_UPGRADE_LEN || memcmp(b, RM_MAGIC_UPGRADE, RM_MAGIC_LEN)) {
        snprintf(err, errlen, "not a pnp identity upgrade statement");
        return -1;
    }
    if (rm_id_parse_pub(b + RM_MAGIC_LEN, RM_ID_PUB_LEN, v1, "the upgrade's v1 identity", err, errlen) < 0 ||
        rm_id_parse_pub(b + RM_MAGIC_LEN + RM_ID_PUB_LEN, RM_ID_PUB2_LEN, v2, "the upgrade's v2 identity", err,
                        errlen) < 0)
        return -1;
    if (v1->ver != 1 || v2->ver != 2 || memcmp(v1->pk, v2->pk, PNP_SLH_PK)) {
        snprintf(err, errlen, "a damaged upgrade statement (the two identities don't share their SLH-DSA key)");
        return -1;
    }
    pnp_sha3_512(d, b, at);
    if (!rm_cverify(b + at, CTX_UPGRADE, d, v2->pk, v2->ed_pk)) {
        snprintf(err, errlen, "the upgrade statement's signature doesn't match (forged, altered or damaged)");
        return -1;
    }
    return 0;
}

/* ---- bundles ---- */

/* SHA3-512 of the first len bytes of fd, read in chunks */
static int hash_prefix(int fd, uint64_t len, uint8_t out[64])
{
    struct pnp_keccak s;
    uint8_t *buf = malloc(CHUNK);
    if (!buf)
        return -1;
    sha3_512_init(&s);
    for (uint64_t off = 0; off < len;) {
        size_t n = len - off < CHUNK ? (size_t)(len - off) : CHUNK;
        if (pread_full(fd, buf, n, off) < 0) {
            free(buf);
            return -1;
        }
        pnp_keccak_absorb(&s, buf, n);
        off += n;
    }
    pnp_keccak_squeeze(&s, out, 64);
    free(buf);
    return 0;
}

/* sizes by version: a public bundle's header, key set, signature; a private bundle's slot */
static size_t bhdr_len(int ver) { return ver == 2 ? RM_BUNDLE_HDR2 : RM_BUNDLE_HDR; }
static size_t set_len(int ver) { return ver == 2 ? RM_SET_PUB2 : RM_SET_PUB; }
static size_t bsig_len(int ver) { return ver == 2 ? RM_CSIG : PNP_SLH_SIG; }
static size_t slot_len(int ver) { return ver == 2 ? RM_SLOT2 : RM_SLOT; }
static uint64_t bundle_size(int ver, uint32_t count)
{
    return bhdr_len(ver) + (uint64_t)count * set_len(ver) + bsig_len(ver);
}
static uint64_t bkey_slots_at(uint32_t count, int prot)
{
    return RM_BKEY_HDR + (prot ? PNP_PROTECT_LEN : 0) + (uint64_t)count;
}

struct rng_ctx {
    struct pnp_rng *rng;
    int failed;
    char *err;
    size_t errlen;
};

/* McEliece's encapsulation draws its own bytes, possibly more than once: through pnp_rng, with a failure remembered
 * (a health test failing stops the whole run) */
static void mce_rnd(void *ctx, uint8_t *out, size_t n)
{
    struct rng_ctx *c = ctx;
    if (c->failed || pnp_rng_fill(c->rng, out, n, c->err, c->errlen) < 0) {
        c->failed = 1;
        memset(out, 0, n);
    }
}

/* Both kinds of bundle, both versions, once their headers are filled in (hdr's ID is filled here, and copied to
 * khdr at 8): count key sets into both files, the public one signed by owner with context ctx (v1: SLH-DSA; v2:
 * composite). */
static int make_bundle(int ver, const char *pub_path, const char *priv_path, uint8_t *hdr,
                       uint8_t khdr[RM_BKEY_HDR + PNP_PROTECT_LEN], const char *ctx, const struct rm_id *owner,
                       uint32_t count, const struct pnp_protect *pp, const uint8_t *key, int force,
                       struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n), char *err, size_t errlen)
{
    struct pnp_out pub, priv;
    int pub_open = 0, priv_open = 0, ret = -1;
    size_t setl = set_len(ver), slotl = slot_len(ver), hl = bhdr_len(ver), sigl = bsig_len(ver);
    uint8_t *pk = malloc(setl), *slot = malloc(slotl), *sig = malloc(sigl);
    uint8_t digest[64], seed[112], addrnd[PNP_SLH_N];
    struct pnp_keccak hs;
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
    sha3_512_init(&hs);
    pnp_keccak_absorb(&hs, hdr, hl);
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
        uint8_t *mce_pk = pk, *fr_pk = pk + PNP_MCE_PK, *ml_pk = fr_pk + PNP_FRODO_PK, *x_pk = ml_pk + PNP_MLKEM_PK;
        uint8_t *mce_sk = slot + 96, *fr_sk = mce_sk + PNP_MCE_SK, *ml_sk = fr_sk + PNP_FRODO_SK;
        uint8_t *x_sk = ml_sk + PNP_MLKEM_SK;
        if (pnp_rng_fill(rng, seed, PNP_MCE_SEED, err, errlen) < 0)
            goto out;
        if (pnp_mce_keygen(mce_pk, mce_sk, seed) < 0) {
            snprintf(err, errlen, "Classic McEliece key generation failed (out of memory?)");
            goto out;
        }
        if (pnp_rng_fill(rng, seed, PNP_FRODO_KEYGEN_RND, err, errlen) < 0)
            goto out;
        pnp_frodo_keygen(fr_pk, fr_sk, seed);
        if (pnp_rng_fill(rng, seed, PNP_MLKEM_KEYGEN_RND, err, errlen) < 0)
            goto out;
        pnp_mlkem_keygen(ml_pk, ml_sk, seed);
        if (ver == 2) { /* X25519: a private key from pnp_rng, its public key X25519(k, 9) */
            if (pnp_rng_fill(rng, x_sk, PNP_X25519_LEN, err, errlen) < 0)
                goto out;
            pnp_x25519_base(x_pk, x_sk);
        }
        pnp_sha3_256(slot, mce_pk, PNP_MCE_PK);
        pnp_sha3_256(slot + 32, fr_pk, PNP_FRODO_PK);
        pnp_sha3_256(slot + 64, ml_pk, PNP_MLKEM_PK);
        if (pp) {
            struct pnp_chacha20 c;
            pnp_protect_stream(&c, key, (int)i + 1);
            pnp_chacha20_xor(&c, slot, slotl);
            explicit_bzero(&c, sizeof c);
        }
        pnp_keccak_absorb(&hs, pk, setl);
        if (pnp_write_all(pub.fd, pk, setl) < 0 || pnp_write_all(priv.fd, slot, slotl) < 0)
            goto werr;
        if (progress)
            progress(i + 1, count);
    }
    pnp_keccak_squeeze(&hs, digest, sizeof digest);
    if (ver == 2) {
        if (rm_csign(sig, ctx, digest, owner, rng, err, errlen) < 0)
            goto out;
    } else {
        if (pnp_rng_fill(rng, addrnd, sizeof addrnd, err, errlen) < 0)
            goto out;
        pnp_slh_sign(sig, digest, sizeof digest, (const uint8_t *)ctx, strlen(ctx), owner->sk, addrnd);
    }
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

/* public bundle header offsets: v1 (remote.h) and v2 (docs/remote-format.md) */
enum { PB_CREATED = 24, PB_EXPIRES = 28, PB_COUNT = 32, PB_PK = 36, PB_LABEL = 100, PB_FOR = 165 };
enum { PB2_ED = 100, PB2_LABEL = 132, PB2_FOR = 197 };

static int owner_ok(int ver, const struct rm_id *owner)
{
    return owner->has_sk && (ver == 1 || owner->ver == 2);
}

int rm_bundle_make(int ver, const char *pub_path, const char *priv_path, const struct rm_id *owner,
                   const uint8_t for_fp[RM_FP_LEN], uint32_t count, int32_t expires, const struct pnp_protect *pp,
                   const uint8_t *key, int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n),
                   char *err, size_t errlen)
{
    if (!owner_ok(ver, owner) || count < 1 || count > RM_MAX_KEYS) {
        snprintf(err, errlen, "a bundle holds 1 to %d keys and needs the owner's private identity%s", RM_MAX_KEYS,
                 ver == 2 ? " (v2)" : "");
        return -1;
    }
    uint8_t hdr[RM_BUNDLE_HDR2], khdr[RM_BKEY_HDR + PNP_PROTECT_LEN];
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, ver == 2 ? RM_MAGIC_BUNDLE2 : RM_MAGIC_BUNDLE, RM_MAGIC_LEN);
    put32(hdr + PB_CREATED, (uint32_t)grp_today(0));
    put32(hdr + PB_EXPIRES, (uint32_t)expires);
    put32(hdr + PB_COUNT, count);
    memcpy(hdr + PB_PK, owner->pk, PNP_SLH_PK);
    size_t lab = ver == 2 ? PB2_LABEL : PB_LABEL;
    if (ver == 2)
        memcpy(hdr + PB2_ED, owner->ed_pk, PNP_ED_PK);
    hdr[lab] = (uint8_t)strlen(owner->label);
    memcpy(hdr + lab + 1, owner->label, strlen(owner->label));
    memcpy(hdr + (ver == 2 ? PB2_FOR : PB_FOR), for_fp, RM_FP_LEN);
    memset(khdr, 0, sizeof khdr);
    memcpy(khdr, pp ? (ver == 2 ? RM_MAGIC_BKEY_P2 : RM_MAGIC_BKEY_P) : ver == 2 ? RM_MAGIC_BKEY2 : RM_MAGIC_BKEY,
           RM_MAGIC_LEN);
    put32(khdr + 24, count);
    put32(khdr + 28, (uint32_t)expires);
    memcpy(khdr + 32, for_fp, RM_FP_LEN);
    return make_bundle(ver, pub_path, priv_path, hdr, khdr, ver == 2 ? CTX_BUNDLE2 : CTX_BUNDLE, owner, count, pp,
                       key, force, rng, progress, err, errlen);
}

/* drop bundle header offsets: public v1 (remote.h), v2 (from the owner's key on: docs/remote-format.md) */
enum { DB_CREATED = 24, DB_START = 28, DB_DAYS = 32, DB_COUNT = 36, DB_PK = 40, DB_LABEL = 104, DB_GRACE = 169 };
enum { DB2_ED = 104, DB2_LABEL = 136, DB2_GRACE = 201 };
/* private (both versions) */
enum { DK_COUNT = 24, DK_START = 28, DK_DAYS = 32, DK_GRACE = 36 };

/* Callers pass bounded values (start <= 2932896, days <= 366, idx < 1000), but the sum is done in 64 bits and
 * clamped anyway, so a value that slipped past a check can't wrap a date round into the past. */
void rm_drop_window(int32_t start, uint32_t days, uint32_t idx, int32_t *first, int32_t *last)
{
    int64_t f = (int64_t)start + (int64_t)idx * days, l = f + days - 1;
    *first = f > INT32_MAX ? INT32_MAX : (int32_t)f;
    *last = l > INT32_MAX ? INT32_MAX : (int32_t)l;
}

int rm_drop_make(int ver, const char *pub_path, const char *priv_path, const struct rm_id *owner, uint32_t count,
                 int32_t start, uint32_t days, uint32_t grace, const struct pnp_protect *pp, const uint8_t *key,
                 int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n), char *err,
                 size_t errlen)
{
    if (!owner_ok(ver, owner) || count < 1 || count > RM_MAX_KEYS || days < 1 || days > RM_DROP_DAYS_MAX ||
        grace > RM_GRACE_MAX || start < 0) {
        snprintf(err, errlen, "a drop bundle holds 1 to %d keys of 1 to %d days each, kept up to %d days after, "
                 "and needs the owner's private identity%s", RM_MAX_KEYS, RM_DROP_DAYS_MAX, RM_GRACE_MAX,
                 ver == 2 ? " (v2)" : "");
        return -1;
    }
    uint8_t hdr[RM_BUNDLE_HDR2], khdr[RM_BKEY_HDR + PNP_PROTECT_LEN];
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, ver == 2 ? RM_MAGIC_DROP2 : RM_MAGIC_DROP, RM_MAGIC_LEN);
    put32(hdr + DB_CREATED, (uint32_t)grp_today(0));
    put32(hdr + DB_START, (uint32_t)start);
    put32(hdr + DB_DAYS, days);
    put32(hdr + DB_COUNT, count);
    memcpy(hdr + DB_PK, owner->pk, PNP_SLH_PK);
    size_t lab = ver == 2 ? DB2_LABEL : DB_LABEL;
    if (ver == 2)
        memcpy(hdr + DB2_ED, owner->ed_pk, PNP_ED_PK);
    hdr[lab] = (uint8_t)strlen(owner->label);
    memcpy(hdr + lab + 1, owner->label, strlen(owner->label));
    put32(hdr + (ver == 2 ? DB2_GRACE : DB_GRACE), grace);
    memset(khdr, 0, sizeof khdr);
    memcpy(khdr, pp ? (ver == 2 ? RM_MAGIC_DKEY_P2 : RM_MAGIC_DKEY_P) : ver == 2 ? RM_MAGIC_DKEY2 : RM_MAGIC_DKEY,
           RM_MAGIC_LEN);
    put32(khdr + DK_COUNT, count);
    put32(khdr + DK_START, (uint32_t)start);
    put32(khdr + DK_DAYS, days);
    put32(khdr + DK_GRACE, grace);
    return make_bundle(ver, pub_path, priv_path, hdr, khdr, ver == 2 ? CTX_DROP_BUNDLE2 : CTX_DROP_BUNDLE, owner,
                       count, pp, key, force, rng, progress, err, errlen);
}

int rm_bundle_read(const char *path, struct rm_bundle *b, char *err, size_t errlen)
{
    uint8_t hdr[RM_BUNDLE_HDR2], digest[64];
    uint8_t *sig = NULL;
    int ret = -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "can't open", path);
    struct stat st;
    int ver = 0, drop = 0;
    if (fstat(fd, &st) == 0 && pread_full(fd, hdr, RM_BUNDLE_HDR, 0) == 0) {
        ver = !memcmp(hdr, RM_MAGIC_BUNDLE, RM_MAGIC_LEN) || !memcmp(hdr, RM_MAGIC_DROP, RM_MAGIC_LEN)     ? 1
              : !memcmp(hdr, RM_MAGIC_BUNDLE2, RM_MAGIC_LEN) || !memcmp(hdr, RM_MAGIC_DROP2, RM_MAGIC_LEN) ? 2
                                                                                                           : 0;
        drop = !memcmp(hdr, RM_MAGIC_DROP, RM_MAGIC_LEN) || !memcmp(hdr, RM_MAGIC_DROP2, RM_MAGIC_LEN);
    }
    if (!ver || (ver == 2 && pread_full(fd, hdr, RM_BUNDLE_HDR2, 0) < 0)) {
        snprintf(err, errlen, "%s isn't a pnp key bundle (or is from a newer pnp)", path);
        goto out;
    }
    memset(b, 0, sizeof *b);
    memcpy(b->id, hdr + 8, RM_ID_LEN);
    b->drop = drop;
    b->ver = ver;
    const uint8_t *label = hdr + (drop ? (ver == 2 ? DB2_LABEL : DB_LABEL) : ver == 2 ? PB2_LABEL : PB_LABEL);
    if (drop) {
        b->created = (int32_t)get32(hdr + DB_CREATED);
        b->start = (int32_t)get32(hdr + DB_START);
        b->days = get32(hdr + DB_DAYS);
        b->count = get32(hdr + DB_COUNT);
        b->grace = get32(hdr + (ver == 2 ? DB2_GRACE : DB_GRACE));
        memcpy(b->owner_pk, hdr + DB_PK, PNP_SLH_PK);
        if (ver == 2)
            memcpy(b->owner_ed, hdr + DB2_ED, PNP_ED_PK);
    } else {
        b->created = (int32_t)get32(hdr + PB_CREATED);
        b->expires = (int32_t)get32(hdr + PB_EXPIRES);
        b->count = get32(hdr + PB_COUNT);
        memcpy(b->owner_pk, hdr + PB_PK, PNP_SLH_PK);
        memcpy(b->for_fp, hdr + (ver == 2 ? PB2_FOR : PB_FOR), RM_FP_LEN);
        if (ver == 2)
            memcpy(b->owner_ed, hdr + PB2_ED, PNP_ED_PK);
    }
    if (b->count < 1 || b->count > RM_MAX_KEYS || label[0] == 0 || label[0] > RM_LABEL_MAX ||
        memchr(label + 1, 0, label[0]) || (uint64_t)st.st_size != bundle_size(ver, b->count) ||
        (drop && (b->days < 1 || b->days > RM_DROP_DAYS_MAX || b->grace > RM_GRACE_MAX || b->start < 0 ||
                  b->start > 2932896))) {
        snprintf(err, errlen, "%s: a damaged or incomplete bundle", path);
        goto out;
    }
    memcpy(b->owner_label, label + 1, label[0]);
    if (drop) {
        int32_t first;
        rm_drop_window(b->start, b->days, b->count - 1, &first, &b->expires);
    }
    sig = malloc(bsig_len(ver));
    uint64_t signed_len = (uint64_t)st.st_size - bsig_len(ver);
    if (!sig || hash_prefix(fd, signed_len, digest) < 0 || pread_full(fd, sig, bsig_len(ver), signed_len) < 0) {
        fail(err, errlen, "can't read", path);
        goto out;
    }
    const char *ctx = ver == 2 ? (drop ? CTX_DROP_BUNDLE2 : CTX_BUNDLE2) : drop ? CTX_DROP_BUNDLE : CTX_BUNDLE;
    int good = ver == 2 ? rm_cverify(sig, ctx, digest, b->owner_pk, b->owner_ed)
                        : pnp_slh_verify(sig, PNP_SLH_SIG, digest, sizeof digest, (const uint8_t *)ctx,
                                         strlen(ctx), b->owner_pk);
    if (!good) {
        snprintf(err, errlen, "%s: its owner's signature doesn't match (damaged or altered)", path);
        goto out;
    }
    for (uint32_t i = 0; ver == 2 && i < b->count; i++) { /* every X25519 key of full order (RFC 7748 6.1) */
        uint8_t x[PNP_X25519_LEN];
        if (pread_full(fd, x, sizeof x, RM_BUNDLE_HDR2 + (uint64_t)(i + 1) * RM_SET_PUB2 - PNP_X25519_LEN) < 0) {
            fail(err, errlen, "can't read", path);
            goto out;
        }
        if (pnp_x25519_low_order(x)) {
            snprintf(err, errlen, "%s: key %u's X25519 key is of low order (every shared secret would be zero): "
                     "the bundle is refused", path, i + 1);
            goto out;
        }
    }
    ret = 0;
out:
    free(sig);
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
    if (fstat(fd, &st) < 0 || pread_full(fd, hdr, RM_BKEY_HDR, 0) < 0) {
        snprintf(err, errlen, "%s isn't a pnp private bundle", path);
        goto out;
    }
    static const char *const magics[8] = {RM_MAGIC_BKEY,  RM_MAGIC_BKEY_P,  RM_MAGIC_DKEY,  RM_MAGIC_DKEY_P,
                                          RM_MAGIC_BKEY2, RM_MAGIC_BKEY_P2, RM_MAGIC_DKEY2, RM_MAGIC_DKEY_P2};
    int m = 0;
    while (m < 8 && memcmp(hdr, magics[m], RM_MAGIC_LEN))
        m++;
    if (m == 8) {
        snprintf(err, errlen, "%s isn't a pnp private bundle (or is from a newer pnp)", path);
        goto out;
    }
    k->prot = m & 1;
    k->drop = (m >> 1) & 1;
    k->ver = m >= 4 ? 2 : 1;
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
    if (k->count < 1 || k->count > RM_MAX_KEYS ||
        (k->drop && (k->days < 1 || k->days > RM_DROP_DAYS_MAX || k->grace > RM_GRACE_MAX || k->start < 0 ||
                     k->start > 2932896)) ||
        (uint64_t)st.st_size != bkey_slots_at(k->count, k->prot) + (uint64_t)k->count * slot_len(k->ver)) {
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

/* the combiner (see the top of this file) */
static int combine(uint8_t keys[80], const uint8_t ss[3][32], const uint8_t hdr[RM_PKG_HDR], const uint8_t pkh[96])
{
    static const char dom[] = "PNP Remote v1";
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, dom, sizeof dom - 1);
    pnp_keccak_absorb(&s, ss, 3 * 32);
    pnp_keccak_absorb(&s, hdr, RM_PKG_HDR);
    pnp_keccak_absorb(&s, pkh, 96);
    pnp_keccak_squeeze(&s, keys, 80);
    pnp_keccak_wipe(&s);
    return pnp_mac_key_fix(keys + 32); /* -1 with chance 2^-126: both sides see it, and the package is refused */
}

static uint64_t auto_size(uint64_t len)
{
    uint64_t n = RM_PKG_MIN_N;
    while (n < len + 24 && n < RM_PKG_MAX_N)
        n <<= 1;
    return n;
}

/* ---- several files in one package (PNPRC002): the list of names and sizes, inside the container */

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

/* the bytes that follow the container's length field: a drop package's sender block and reply bundle, then the
 * list (several files only), then each file in turn */
struct src {
    int nin, cur;
    const int *fds;
    const uint64_t *sizes;
    const char *const *paths;
    uint64_t left; /* still to read from file cur */
    const uint8_t *list;
    size_t llen, lpos;
    const uint8_t *pre; /* the sender block */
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

/* a drop package's sender block (remote.h) */
static void sender_block(uint8_t b[RM_SENDER_LEN], const struct rm_id *id, uint64_t reply_len)
{
    memset(b, 0, RM_SENDER_LEN);
    memcpy(b, id->pk, PNP_SLH_PK);
    b[PNP_SLH_PK] = (uint8_t)strlen(id->label);
    memcpy(b + PNP_SLH_PK + 1, id->label, strlen(id->label));
    put64(b + PNP_SLH_PK + 1 + RM_LABEL_MAX, reply_len);
}

int rm_sender_parse(const uint8_t b[RM_SENDER_LEN], struct rm_id *id, uint64_t *reply_len, char *err,
                    size_t errlen)
{
    memset(id, 0, sizeof *id);
    const uint8_t *l = b + PNP_SLH_PK;
    if (l[0] == 0 || l[0] > RM_LABEL_MAX || memchr(l + 1, 0, l[0])) {
        snprintf(err, errlen, "damaged package (the sender's name)");
        return -1;
    }
    memcpy(id->pk, b, PNP_SLH_PK);
    memcpy(id->label, l + 1, l[0]);
    *reply_len = get64(l + 1 + RM_LABEL_MAX);
    if (*reply_len && (*reply_len < 200 + RM_SET_PUB + PNP_SLH_SIG || *reply_len > RM_REPLY_MAX)) {
        snprintf(err, errlen, "damaged package (the reply bundle's length)");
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

int rm_pkg_encrypt(const char *const *in_paths, int nin, const char *out_path, const char *bundle_path,
                   const struct rm_bundle *b, uint32_t idx, const struct rm_id *sender, const char *reply_path,
                   uint64_t size, int force, struct pnp_rng *rng, char *err, size_t errlen)
{
    int bfd = -1, out_open = 0, ret = -1, rfd = -1;
    uint64_t rlen = 0;
    uint8_t pre[RM_SENDER_LEN];
    int fds[RM_FILES_MAX];
    uint64_t sizes[RM_FILES_MAX];
    uint8_t *list = NULL;
    size_t llen = 0;
    for (int i = 0; i < RM_FILES_MAX; i++)
        fds[i] = -1;
    struct pnp_out o;
    uint8_t *pk = malloc(RM_SET_PUB), *buf = malloc(CHUNK), *sig = malloc(PNP_SLH_SIG);
    uint8_t hdr[RM_PKG_HDR], ss[3][32], pkh[96], keys[80], rnd[96], digest[64], tag[16];
    struct pnp_keccak hs;
    struct pnp_chacha20 cc;
    struct pnp_mac mac;
    memset(&cc, 0, sizeof cc);
    if (!pk || !buf || !sig) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (!sender->has_sk || idx >= b->count || b->ver != 1) {
        snprintf(err, errlen, "no such key in the bundle, or no private identity to sign with");
        goto out;
    }
    uint64_t len;
    if (inputs_open(in_paths, nin, fds, sizes, &list, &llen, &len, err, errlen) < 0)
        goto out;
    if (b->drop) { /* the sender block, and the reply bundle */
        if (reply_path) {
            struct stat st;
            rfd = open(reply_path, O_RDONLY | O_CLOEXEC);
            if (rfd < 0 || fstat(rfd, &st) < 0) {
                fail(err, errlen, "can't open", reply_path);
                goto out;
            }
            rlen = (uint64_t)st.st_size;
        }
        sender_block(pre, sender, rlen);
#ifdef PNP_TEST
        if (getenv("PNP_TEST_WRONG_SIGNER")) /* test hook: the identity inside isn't the one that signs */
            pre[0] ^= 1;
#endif
        len += RM_SENDER_LEN + rlen;
    } else if (reply_path) {
        snprintf(err, errlen, "a reply bundle goes only in a drop package");
        goto out;
    }
    uint64_t maxn = b->drop ? RM_DPKG_MAX_N : RM_PKG_MAX_N;
    uint64_t n = size ? size : auto_size(len);
    if (n < len + 24 || n > maxn) {
        snprintf(err, errlen, "%s doesn't fit: a remote package holds at most n - 24 bytes, n at most %s",
                 nin > 1 ? "the files" : in_paths[0], b->drop ? "128 GiB in a drop package" : "256 GiB");
        goto out;
    }
    struct src src = {nin, 0, fds, sizes, in_paths, sizes[0], list, llen, 0, b->drop ? pre : NULL,
                      b->drop ? RM_SENDER_LEN : 0, 0, rfd, rlen};
    /* the key set */
    bfd = open(bundle_path, O_RDONLY | O_CLOEXEC);
    if (bfd < 0 || pread_full(bfd, pk, RM_SET_PUB, RM_BUNDLE_HDR + (uint64_t)idx * RM_SET_PUB) < 0) {
        fail(err, errlen, "can't read the bundle", bundle_path);
        goto out;
    }
    const uint8_t *mce_pk = pk, *fr_pk = pk + PNP_MCE_PK, *ml_pk = fr_pk + PNP_FRODO_PK;
    pnp_sha3_256(pkh, mce_pk, PNP_MCE_PK);
    pnp_sha3_256(pkh + 32, fr_pk, PNP_FRODO_PK);
    pnp_sha3_256(pkh + 64, ml_pk, PNP_MLKEM_PK);
    /* the header, with the three encapsulations */
    memcpy(hdr, b->drop ? (nin > 1 ? RM_MAGIC_DPKG2 : RM_MAGIC_DPKG) : nin > 1 ? RM_MAGIC_PKG2 : RM_MAGIC_PKG,
           RM_MAGIC_LEN);
    memcpy(hdr + 8, b->id, RM_ID_LEN);
    put32(hdr + 24, idx);
    uint8_t *ct_mce = hdr + 28, *ct_fr = ct_mce + PNP_MCE_CT, *ct_ml = ct_fr + PNP_FRODO_CT;
    struct rng_ctx rc = {rng, 0, err, errlen};
    pnp_mce_encaps(ct_mce, ss[0], mce_pk, mce_rnd, &rc);
    if (rc.failed)
        goto out;
    if (pnp_rng_fill(rng, rnd, PNP_FRODO_ENCAPS_RND, err, errlen) < 0)
        goto out;
    pnp_frodo_encaps(ct_fr, ss[1], fr_pk, rnd);
    if (pnp_rng_fill(rng, rnd, PNP_MLKEM_ENCAPS_RND, err, errlen) < 0)
        goto out;
    if (pnp_mlkem_encaps(ct_ml, ss[2], ml_pk, rnd) < 0) {
        snprintf(err, errlen, "the bundle's ML-KEM key is damaged");
        goto out;
    }
    put64(hdr + RM_PKG_HDR - 8, n);
    if (combine(keys, (const uint8_t(*)[32])ss, hdr, pkh) < 0) {
        snprintf(err, errlen, "an unusable key came out of the combiner (chance 2^-126); try again");
        goto out;
    }
    /* write: header, then the encrypted container, MACed and hashed as it goes */
    if (pnp_out_open(&o, out_path, 0644, err, errlen) < 0)
        goto out;
    out_open = 1;
    uint8_t nonce[12] = {0};
    pnp_chacha20_init(&cc, keys, nonce);
    pnp_mac_init(&mac, keys + 32);
    sha3_512_init(&hs);
    pnp_mac_feed(&mac, hdr, sizeof hdr);
    pnp_keccak_absorb(&hs, hdr, sizeof hdr);
    if (pnp_write_all(o.fd, hdr, sizeof hdr) < 0)
        goto werr;
    uint64_t body = n - 16, done = 0, copied = 0;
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
        if (b->drop) /* a drop package's signature covers the decrypted container */
            pnp_keccak_absorb(&hs, buf, m);
        pnp_chacha20_xor(&cc, buf, m);
        pnp_mac_feed(&mac, buf, m);
        if (!b->drop) /* a remote package's, everything as written */
            pnp_keccak_absorb(&hs, buf, m);
        if (pnp_write_all(o.fd, buf, m) < 0)
            goto werr;
        done += m;
    }
    if (b->drop) { /* the signature, encrypted, then the tag over it all */
        pnp_keccak_squeeze(&hs, digest, sizeof digest);
        if (pnp_rng_fill(rng, rnd, PNP_SLH_N, err, errlen) < 0)
            goto out;
        pnp_slh_sign(sig, digest, sizeof digest, (const uint8_t *)CTX_DROP_PKG, sizeof CTX_DROP_PKG - 1, sender->sk,
                     rnd);
        pnp_chacha20_xor(&cc, sig, PNP_SLH_SIG);
        pnp_mac_feed(&mac, sig, PNP_SLH_SIG);
        pnp_mac_final(&mac, tag);
        for (int i = 0; i < 16; i++)
            tag[i] ^= keys[64 + i];
        if (pnp_write_all(o.fd, sig, PNP_SLH_SIG) < 0 || pnp_write_all(o.fd, tag, sizeof tag) < 0)
            goto werr;
    } else {
        pnp_mac_final(&mac, tag);
        for (int i = 0; i < 16; i++)
            tag[i] ^= keys[64 + i];
        pnp_keccak_absorb(&hs, tag, sizeof tag);
        if (pnp_write_all(o.fd, tag, sizeof tag) < 0)
            goto werr;
        pnp_keccak_squeeze(&hs, digest, sizeof digest);
        if (pnp_rng_fill(rng, rnd, PNP_SLH_N, err, errlen) < 0)
            goto out;
        pnp_slh_sign(sig, digest, sizeof digest, (const uint8_t *)CTX_PKG, sizeof CTX_PKG - 1, sender->sk, rnd);
        if (pnp_write_all(o.fd, sig, PNP_SLH_SIG) < 0)
            goto werr;
    }
    if (pnp_out_commit(&o, force, err, errlen) < 0)
        goto out;
    ret = 0;
    goto out;
werr:
    fail(err, errlen, "can't write", out_path);
out:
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
    free(list);
    free(pk);
    free(buf);
    free(sig);
    explicit_bzero(ss, sizeof ss);
    explicit_bzero(keys, sizeof keys);
    explicit_bzero(rnd, sizeof rnd);
    explicit_bzero(&cc, sizeof cc);
    explicit_bzero(&mac, sizeof mac);
    return ret;
}

int rm_pkg_peek(const char *path, struct rm_pkg *p, char *err, size_t errlen)
{
    uint8_t h[RM_MAGIC_LEN + RM_ID_LEN + 4], nb[8];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "can't open", path);
    struct stat st;
    memset(p, 0, sizeof *p);
    int ok = fstat(fd, &st) == 0 && pread_full(fd, h, sizeof h, 0) == 0;
    p->ver = ok && !memcmp(h, RM_MAGIC_ENV, RM_MAGIC_LEN) ? 2 : 1;
    ok = ok &&
         (p->ver == 2 || !memcmp(h, RM_MAGIC_PKG, RM_MAGIC_LEN) || !memcmp(h, RM_MAGIC_PKG2, RM_MAGIC_LEN) ||
          !memcmp(h, RM_MAGIC_DPKG, RM_MAGIC_LEN) || !memcmp(h, RM_MAGIC_DPKG2, RM_MAGIC_LEN)) &&
         pread_full(fd, nb, 8, (p->ver == 2 ? RM2_PKG_HDR : RM_PKG_HDR) - 8) == 0;
    close(fd);
    if (!ok) {
        snprintf(err, errlen, "%s isn't a pnp remote package", path);
        return -1;
    }
    memcpy(p->bundle_id, h + 8, RM_ID_LEN);
    p->multi = !memcmp(h, RM_MAGIC_PKG2, RM_MAGIC_LEN) || !memcmp(h, RM_MAGIC_DPKG2, RM_MAGIC_LEN);
    p->drop = !memcmp(h, RM_MAGIC_DPKG, RM_MAGIC_LEN) || !memcmp(h, RM_MAGIC_DPKG2, RM_MAGIC_LEN);
    p->idx = get32(h + 24);
    p->n = get64(nb);
    uint64_t total = p->ver == 2 ? RM2_PKG_HDR + RM2_SEALED + p->n : RM_PKG_HDR + p->n + PNP_SLH_SIG;
    if (p->n < RM_PKG_MIN_N || p->n > (p->drop ? RM_DPKG_MAX_N : RM_PKG_MAX_N) || (uint64_t)st.st_size != total) {
        snprintf(err, errlen, "%s: a damaged or incomplete remote package", path);
        return -1;
    }
    return 0;
}

int rm_bkey_destroy(const char *path, const struct rm_bkey *k, uint32_t idx, char *err, size_t errlen)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "the key couldn't be destroyed: can't open", path);
    size_t sl = slot_len(k->ver);
    uint8_t *z = calloc(1, sl), one = 1;
    uint64_t base = bkey_slots_at(k->count, k->prot);
    int ok = z && pwrite(fd, z, sl, (off_t)(base + (uint64_t)idx * sl)) == (ssize_t)sl &&
             fsync(fd) == 0 && pwrite(fd, &one, 1, (off_t)(base - k->count + idx)) == 1 && fsync(fd) == 0;
    free(z);
    close(fd);
    if (!ok)
        return fail(err, errlen, "the key couldn't be destroyed in", path);
    return 0;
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

/* Where a PNPRC002 package's contents go: the list is gathered first, then each file is written in turn into a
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

/* A drop package's sender block and reply bundle, at the start of its contents: gathered, then the reply bundle
 * written to its part file (when not verifying) */
struct dsink {
    int verify, ropen;
    uint8_t sb[RM_SENDER_LEN];
    size_t have;
    uint64_t rlen, rleft;
    struct rm_id sender;
    struct pnp_out ro;
    const char *reply_path;
};

/* takes what it needs of d (k bytes) into the sender block and reply bundle; *used: how many. total: the contents'
 * length. 0, or -1 with err. */
static int ds_feed(struct dsink *s, const uint8_t *d, size_t k, uint64_t total, size_t *used, char *err,
                   size_t errlen)
{
    *used = 0;
    if (s->have < RM_SENDER_LEN) {
        size_t take = k < RM_SENDER_LEN - s->have ? k : RM_SENDER_LEN - s->have;
        memcpy(s->sb + s->have, d, take);
        s->have += take, *used += take, d += take, k -= take;
        if (s->have < RM_SENDER_LEN)
            return 0;
        if (rm_sender_parse(s->sb, &s->sender, &s->rlen, err, errlen) < 0)
            return -1;
        if (s->rlen > total - RM_SENDER_LEN) {
            snprintf(err, errlen, "damaged package (a reply bundle longer than its contents)");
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

int rm_pkg_decrypt(const char *pkg_path, const char *bkey_path, const uint8_t sender_pk[PNP_SLH_PK],
                   const uint8_t *key, const char *out_path, int force, int verify, char **files,
                   struct rm_drop_info *di, char *err, size_t errlen)
{
    struct msink ms = {verify, -1, -1, NULL, NULL, 0, {0, NULL, NULL, 0}, 0, 0, 0};
    struct dsink ds;
    memset(&ds, 0, sizeof ds);
    ds.verify = verify;
    struct pnp_keccak hs;
    pnp_keccak_init(&hs, PNP_SHA3_512_RATE, 0x06);
    if (files)
        *files = NULL;
    int fd = -1, kfd = -1, out_open = 0, ret = -1;
    struct pnp_out o;
    struct rm_pkg p;
    struct rm_bkey k;
    uint8_t *slot = malloc(RM_SLOT), *buf = malloc(CHUNK), *sig = malloc(PNP_SLH_SIG);
    uint8_t hdr[RM_PKG_HDR], ss[3][32], keys[80], digest[64], tag[16], want[16], state;
    struct pnp_chacha20 cc;
    struct pnp_mac mac;
    memset(&cc, 0, sizeof cc);
    memset(&mac, 0, sizeof mac);
    if (!slot || !buf || !sig) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (rm_pkg_peek(pkg_path, &p, err, errlen) < 0)
        goto out;
    if (p.ver != 1) {
        snprintf(err, errlen, "%s: a v2 package (rm_env_decrypt opens it)", pkg_path);
        goto out;
    }
    if (p.drop != (di != NULL) || (!p.drop && !sender_pk)) {
        snprintf(err, errlen, "%s: %s", pkg_path, p.drop ? "a drop package, but no drop bundle to open it"
                                                         : "a remote package, but no sender to check it against");
        goto out;
    }
    ds.reply_path = p.drop ? di->reply_path : NULL;
    fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    uint64_t signed_len = RM_PKG_HDR + p.n;
    /* a remote package: the sender's signature first, so nothing else is done for a package the expected sender
     * didn't sign. A drop package's sender is inside: its signature is checked once decrypted (below). */
    if (fd < 0 || (!p.drop && (hash_prefix(fd, signed_len, digest) < 0 ||
                               pread_full(fd, sig, PNP_SLH_SIG, signed_len) < 0)) ||
        pread_full(fd, hdr, RM_PKG_HDR, 0) < 0) {
        fail(err, errlen, "can't read", pkg_path);
        goto out;
    }
    if (!p.drop && !pnp_slh_verify(sig, PNP_SLH_SIG, digest, sizeof digest, (const uint8_t *)CTX_PKG,
                                   sizeof CTX_PKG - 1, sender_pk)) {
        snprintf(err, errlen, "%s isn't signed by the identity its bundle was made for (forged, altered or "
                 "damaged); nothing was decrypted", pkg_path);
        goto out;
    }
    /* the slot */
    if (rm_bkey_read(bkey_path, &k, NULL, 0, err, errlen) < 0)
        goto out;
    if (memcmp(k.id, p.bundle_id, RM_ID_LEN) || p.idx >= k.count || k.drop != p.drop || k.ver != 1) {
        snprintf(err, errlen, "%s isn't the private bundle for %s", bkey_path, pkg_path);
        goto out;
    }
    if (p.drop && drop_live(pkg_path, bkey_path, &k, p.idx, &di->first, &di->last, err, errlen) < 0)
        goto out;
    if (k.prot && !key) {
        snprintf(err, errlen, "%s is protected with a passphrase", bkey_path);
        goto out;
    }
    uint64_t base = bkey_slots_at(k.count, k.prot);
    kfd = open(bkey_path, O_RDONLY | O_CLOEXEC);
    if (kfd < 0 || pread_full(kfd, &state, 1, base - k.count + p.idx) < 0 ||
        pread_full(kfd, slot, RM_SLOT, base + (uint64_t)p.idx * RM_SLOT) < 0) {
        fail(err, errlen, "can't read", bkey_path);
        goto out;
    }
    if (state != 0) {
        if (p.drop)
            snprintf(err, errlen, "drop key %u of this bundle was retired or destroyed: the package can't be read",
                     (unsigned)p.idx + 1);
        else
            snprintf(err, errlen, "key %u of this bundle was already used and destroyed: each key opens one package "
                     "(was the bundle given to two senders, or is this package a copy?)", (unsigned)p.idx + 1);
        goto out;
    }
    if (k.prot) {
        pnp_protect_stream(&cc, key, (int)p.idx + 1);
        pnp_chacha20_xor(&cc, slot, RM_SLOT);
    }
    const uint8_t *mce_sk = slot + 96, *fr_sk = mce_sk + PNP_MCE_SK, *ml_sk = fr_sk + PNP_FRODO_SK;
    const uint8_t *ct_mce = hdr + 28, *ct_fr = ct_mce + PNP_MCE_CT, *ct_ml = ct_fr + PNP_FRODO_CT;
    pnp_mce_decaps(ss[0], ct_mce, mce_sk);
    pnp_frodo_decaps(ss[1], ct_fr, fr_sk);
    if (pnp_mlkem_decaps(ss[2], ct_ml, ml_sk) < 0) {
        snprintf(err, errlen, "%s: the key is damaged (or the passphrase was wrong)", bkey_path);
        goto out;
    }
    if (combine(keys, (const uint8_t(*)[32])ss, hdr, slot) < 0) {
        snprintf(err, errlen, "%s: unusable key (chance 2^-126)", pkg_path);
        goto out;
    }
    /* the body: decrypt into the output's part file, MACing the ciphertext; nothing is placed unless the tag
     * matches */
    if (p.multi) {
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
    uint8_t nonce[12] = {0};
    pnp_chacha20_init(&cc, keys, nonce);
    pnp_mac_init(&mac, keys + 32);
    pnp_mac_feed(&mac, hdr, sizeof hdr);
    pnp_keccak_absorb(&hs, hdr, sizeof hdr);
    uint64_t body = p.n - 16, done = 0, len = 0, written = 0;
    while (done < body) {
        size_t m = body - done < CHUNK ? (size_t)(body - done) : CHUNK, start = 0;
        if (pread_full(fd, buf, m, RM_PKG_HDR + done) < 0) {
            fail(err, errlen, "can't read", pkg_path);
            goto out;
        }
        pnp_mac_feed(&mac, buf, m);
        pnp_chacha20_xor(&cc, buf, m);
        if (p.drop)
            pnp_keccak_absorb(&hs, buf, m);
        if (done == 0) {
            len = get64(buf);
            if (len > p.n - 24)
                len = 0; /* forged: the tag check below fails; nothing is written meanwhile */
            if ((p.multi && len == 0) || (p.drop && len < RM_SENDER_LEN)) {
                snprintf(err, errlen, "%s: damaged package (no contents); nothing was written and the key was kept",
                         pkg_path);
                goto out;
            }
            start = 8;
        }
        size_t w = written < len ? (size_t)(len - written < m - start ? len - written : m - start) : 0;
        const uint8_t *d = buf + start;
        written += w;
        if (p.drop && (ds.have < RM_SENDER_LEN || ds.rleft)) { /* the sender block and reply bundle come first */
            size_t used;
            if (ds_feed(&ds, d, w, len, &used, err, errlen) < 0)
                goto out;
            d += used, w -= used;
        }
        uint64_t total = p.drop ? len - RM_SENDER_LEN - ds.rlen : len; /* the files' part of the contents */
        if (w && p.multi) {
            if (ms_feed(&ms, d, w, total, err, errlen) < 0)
                goto out; /* the sender made it so (a remote package's signature passed); nothing is placed */
        } else if (w && !verify && pnp_write_all(o.fd, d, w) < 0) {
            fail(err, errlen, "can't write", out_path);
            goto out;
        }
        done += m;
    }
    uint64_t tag_at = RM_PKG_HDR + body;
    if (p.drop) { /* the encrypted signature, under the MAC */
        if (pread_full(fd, sig, PNP_SLH_SIG, tag_at) < 0) {
            fail(err, errlen, "can't read", pkg_path);
            goto out;
        }
        pnp_mac_feed(&mac, sig, PNP_SLH_SIG);
        pnp_chacha20_xor(&cc, sig, PNP_SLH_SIG);
        tag_at += PNP_SLH_SIG;
    }
    pnp_mac_final(&mac, want);
    if (pread_full(fd, tag, 16, tag_at) < 0) {
        fail(err, errlen, "can't read", pkg_path);
        goto out;
    }
    for (int i = 0; i < 16; i++)
        tag[i] ^= keys[64 + i];
    if (pnp_mac_tag_cmp(tag, want) != 0) {
        snprintf(err, errlen, "%s: the integrity check failed (damaged, or not made with this bundle); nothing was "
                 "written and the key was kept", pkg_path);
        goto out;
    }
    if (p.drop) { /* the sender inside, and their signature over the header and everything decrypted */
        if (ds.have < RM_SENDER_LEN || ds.rleft) {
            snprintf(err, errlen, "%s: damaged package (its sender block is cut short)", pkg_path);
            goto out;
        }
        pnp_keccak_squeeze(&hs, digest, sizeof digest);
        if (!pnp_slh_verify(sig, PNP_SLH_SIG, digest, sizeof digest, (const uint8_t *)CTX_DROP_PKG,
                            sizeof CTX_DROP_PKG - 1, ds.sender.pk)) {
            snprintf(err, errlen, "%s: the signature inside doesn't match the identity inside (forged or damaged); "
                     "nothing was written", pkg_path);
            goto out;
        }
        di->sender = ds.sender;
        di->has_reply = ds.rlen != 0;
    }
    char warn[1600] = "";
    if (p.multi) {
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
    if (p.drop && !verify) { /* the side files: the sender's public identity, and the reply bundle */
        char e2[1024] = "";
        if (rm_id_write_pub(&ds.sender, di->sender_path, force, e2, sizeof e2) < 0 ||
            (ds.ropen && pnp_out_commit(&ds.ro, force, e2, sizeof e2) < 0))
            snprintf(warn + strlen(warn), sizeof warn - strlen(warn), "%sdecrypted, but a side file couldn't be "
                     "written: %s", warn[0] ? "; " : "", e2);
    }
    ret = 0;
    snprintf(err, errlen, "%s", warn);
    if (!verify && !p.drop && rm_bkey_destroy(bkey_path, &k, p.idx, err, errlen) < 0)
        ret = 0; /* decrypted; err says the key couldn't be destroyed */
out:
    if (out_open)
        pnp_out_discard(&o);
    if (ds.ropen)
        pnp_out_discard(&ds.ro);
    pnp_keccak_wipe(&hs);
    ms_discard(&ms);
    rm_list_free(&ms.l);
    free(ms.list);
    if (fd >= 0)
        close(fd);
    if (kfd >= 0)
        close(kfd);
    if (slot)
        explicit_bzero(slot, RM_SLOT);
    if (buf)
        explicit_bzero(buf, CHUNK);
    free(slot);
    free(buf);
    free(sig);
    explicit_bzero(ss, sizeof ss);
    explicit_bzero(keys, sizeof keys);
    explicit_bzero(&cc, sizeof cc);
    explicit_bzero(&mac, sizeof mac);
    return ret;
}

/* ---- v2 packages (PNPRE002): one layout for paired and drop packages, the sender sealed inside ---- */

/* the v2 combiner: (ChaCha20 key 32 || MAC key 32 || tag pad 16) = SHAKE256("PNP Remote v2" || the four shared
 * secrets || the clear header (all four ciphertexts, X25519's being the ephemeral public key) || SHA3-256 of the
 * three post-quantum public keys || the recipient's X25519 public key). X25519's public keys go in raw, as X-Wing
 * does: a DH shared secret alone isn't bound to the exchange. */
static int combine2(uint8_t keys[80], const uint8_t ss[4][32], const uint8_t hdr[RM2_PKG_HDR], const uint8_t pkh[96],
                    const uint8_t xpk[PNP_X25519_LEN])
{
    static const char dom[] = "PNP Remote v2";
    struct pnp_keccak s;
    pnp_shake256_init(&s);
    pnp_keccak_absorb(&s, dom, sizeof dom - 1);
    pnp_keccak_absorb(&s, ss, 4 * 32);
    pnp_keccak_absorb(&s, hdr, RM2_PKG_HDR);
    pnp_keccak_absorb(&s, pkh, 96);
    pnp_keccak_absorb(&s, xpk, PNP_X25519_LEN);
    pnp_keccak_squeeze(&s, keys, 80);
    pnp_keccak_wipe(&s);
    return pnp_mac_key_fix(keys + 32);
}

/* the ChaCha20 stream with the package key: nonce 0 the container, nonce 1 the sealed header */
static void env_stream(struct pnp_chacha20 *c, const uint8_t keys[80], uint8_t which)
{
    uint8_t nonce[12] = {0};
    nonce[0] = which;
    pnp_chacha20_init(c, keys, nonce);
}

/* the sealed header's first RM2_SENDER bytes: kind, the sender's public keys and label */
static void sender2(uint8_t *b, int kind, const struct rm_id *id)
{
    memset(b, 0, RM2_SENDER);
    b[0] = (uint8_t)kind;
    memcpy(b + 1, id->pk, PNP_SLH_PK);
    memcpy(b + 1 + PNP_SLH_PK, id->ed_pk, PNP_ED_PK);
    size_t ll = strlen(id->label);
    b[1 + PNP_SLH_PK + PNP_ED_PK] = (uint8_t)ll;
    memcpy(b + 2 + PNP_SLH_PK + PNP_ED_PK, id->label, ll);
}

static int sender2_parse(const uint8_t *b, int *kind, struct rm_id *id, char *err, size_t errlen)
{
    const uint8_t *l = b + 1 + PNP_SLH_PK + PNP_ED_PK;
    memset(id, 0, sizeof *id);
    if ((b[0] != RM2_KIND_FILE && b[0] != RM2_KIND_FILES) || l[0] == 0 || l[0] > RM_LABEL_MAX ||
        memchr(l + 1, 0, l[0])) {
        snprintf(err, errlen, "damaged package (its sealed header's kind or sender's name)");
        return -1;
    }
    for (size_t i = 1u + l[0]; i < 1u + RM_LABEL_MAX; i++)
        if (l[i]) {
            snprintf(err, errlen, "damaged package (its sealed header's sender's name)");
            return -1;
        }
    *kind = b[0];
    id->ver = 2;
    memcpy(id->pk, b + 1, PNP_SLH_PK);
    memcpy(id->ed_pk, b + 1 + PNP_SLH_PK, PNP_ED_PK);
    memcpy(id->label, l + 1, l[0]);
    return 0;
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
    uint8_t *pk = malloc(RM_SET_PUB2), *buf = malloc(CHUNK), *sealed = malloc(RM2_SEALED);
    uint8_t hdr[RM2_PKG_HDR], ss[4][32], pkh[96], keys[80], rnd[96], esk[PNP_X25519_LEN], d[64], tag[16];
    struct pnp_keccak hs;
    struct pnp_chacha20 cc;
    struct pnp_mac mac;
    memset(&cc, 0, sizeof cc);
    memset(&mac, 0, sizeof mac);
    if (!pk || !buf || !sealed) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (b->ver != 2 || sender->ver != 2 || !sender->has_sk || idx >= b->count) {
        snprintf(err, errlen, "a v2 package needs a v2 bundle, a key in it, and a v2 private identity to sign with");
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
    uint64_t n = size ? size : auto_size(len);
    if (n < len + 24 || n > RM_PKG_MAX_N) {
        snprintf(err, errlen, "%s doesn't fit: a remote package holds at most n - 24 bytes, n at most 256 GiB",
                 nin > 1 ? "the files" : in_paths[0]);
        goto out;
    }
    struct src src = {nin, 0, fds, sizes, in_paths, sizes[0], list, llen, 0, pre, sizeof pre, 0, rfd, rlen};
    /* the key set */
    bfd = open(bundle_path, O_RDONLY | O_CLOEXEC);
    if (bfd < 0 || pread_full(bfd, pk, RM_SET_PUB2, RM_BUNDLE_HDR2 + (uint64_t)idx * RM_SET_PUB2) < 0) {
        fail(err, errlen, "can't read the bundle", bundle_path);
        goto out;
    }
    const uint8_t *mce_pk = pk, *fr_pk = pk + PNP_MCE_PK, *ml_pk = fr_pk + PNP_FRODO_PK, *x_pk = ml_pk + PNP_MLKEM_PK;
    pnp_sha3_256(pkh, mce_pk, PNP_MCE_PK);
    pnp_sha3_256(pkh + 32, fr_pk, PNP_FRODO_PK);
    pnp_sha3_256(pkh + 64, ml_pk, PNP_MLKEM_PK);
    /* the clear header, with the four encapsulations */
    memcpy(hdr, RM_MAGIC_ENV, RM_MAGIC_LEN);
    memcpy(hdr + 8, b->id, RM_ID_LEN);
    put32(hdr + 24, idx);
    uint8_t *ct_mce = hdr + 28, *ct_fr = ct_mce + PNP_MCE_CT, *ct_ml = ct_fr + PNP_FRODO_CT;
    uint8_t *epk = ct_ml + PNP_MLKEM_CT;
    struct rng_ctx rc = {rng, 0, err, errlen};
    pnp_mce_encaps(ct_mce, ss[0], mce_pk, mce_rnd, &rc);
    if (rc.failed)
        goto out;
    if (pnp_rng_fill(rng, rnd, PNP_FRODO_ENCAPS_RND, err, errlen) < 0)
        goto out;
    pnp_frodo_encaps(ct_fr, ss[1], fr_pk, rnd);
    if (pnp_rng_fill(rng, rnd, PNP_MLKEM_ENCAPS_RND, err, errlen) < 0)
        goto out;
    if (pnp_mlkem_encaps(ct_ml, ss[2], ml_pk, rnd) < 0) {
        snprintf(err, errlen, "the bundle's ML-KEM key is damaged");
        goto out;
    }
    if (pnp_rng_fill(rng, esk, sizeof esk, err, errlen) < 0) /* X25519: an ephemeral key, used once */
        goto out;
    pnp_x25519_base(epk, esk);
    if (pnp_x25519(ss[3], esk, x_pk) < 0) {
        snprintf(err, errlen, "the bundle's X25519 key is of low order (the shared secret would be zero): refused");
        goto out;
    }
    put64(hdr + RM2_PKG_HDR - 8, n);
    if (combine2(keys, (const uint8_t(*)[32])ss, hdr, pkh, x_pk) < 0) {
        snprintf(err, errlen, "an unusable key came out of the combiner (chance 2^-126); try again");
        goto out;
    }
    /* write: the clear header, a gap for the sealed header (filled once the container is signed), the container,
     * MACed and hashed (encrypted, as the recipient checks it before decrypting) as it goes */
    sender2(sealed, nin > 1 ? RM2_KIND_FILES : RM2_KIND_FILE, sender);
#ifdef PNP_TEST
    if (getenv("PNP_TEST_WRONG_SIGNER")) /* test hook: the sender named isn't the one that signs */
        sealed[1] ^= 1;
#endif
    if (pnp_out_open(&o, out_path, 0644, err, errlen) < 0)
        goto out;
    out_open = 1;
    env_stream(&cc, keys, 0);
    pnp_mac_init(&mac, keys + 32);
    sha3_512_init(&hs);
    pnp_mac_feed(&mac, hdr, sizeof hdr);
    pnp_keccak_absorb(&hs, hdr, sizeof hdr);
    pnp_keccak_absorb(&hs, sealed, RM2_SENDER);
    memset(buf, 0, RM2_SEALED);
    if (pnp_write_all(o.fd, hdr, sizeof hdr) < 0 || pnp_write_all(o.fd, buf, RM2_SEALED) < 0)
        goto werr;
    uint64_t body = n - 16, done = 0, copied = 0;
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
        pnp_chacha20_xor(&cc, buf, m);
        pnp_mac_feed(&mac, buf, m);
        pnp_keccak_absorb(&hs, buf, m);
        if (pnp_write_all(o.fd, buf, m) < 0)
            goto werr;
        done += m;
    }
    /* sign d, seal the header, MAC it last, then the tag; the sealed header goes into its gap */
    pnp_keccak_squeeze(&hs, d, sizeof d);
    if (rm_csign(sealed + RM2_SENDER, CTX_PKG2, d, sender, rng, err, errlen) < 0)
        goto out;
    env_stream(&cc, keys, 1);
    pnp_chacha20_xor(&cc, sealed, RM2_SEALED);
    pnp_mac_feed(&mac, sealed, RM2_SEALED);
    pnp_mac_final(&mac, tag);
    for (int i = 0; i < 16; i++)
        tag[i] ^= keys[64 + i];
    if (pnp_write_all(o.fd, tag, sizeof tag) < 0 ||
        pwrite(o.fd, sealed, RM2_SEALED, (off_t)RM2_PKG_HDR) != (ssize_t)RM2_SEALED)
        goto werr;
    if (pnp_out_commit(&o, force, err, errlen) < 0)
        goto out;
    ret = 0;
    goto out;
werr:
    fail(err, errlen, "can't write", out_path);
out:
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
    free(list);
    free(pk);
    free(buf);
    free(sealed);
    explicit_bzero(ss, sizeof ss);
    explicit_bzero(keys, sizeof keys);
    explicit_bzero(rnd, sizeof rnd);
    explicit_bzero(esk, sizeof esk);
    explicit_bzero(&cc, sizeof cc);
    explicit_bzero(&mac, sizeof mac);
    return ret;
}

/* the start of a v2 package's contents: R (8 bytes), then a reply bundle of R bytes, written to its part file */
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
        if (s->rlen > total - 8 || s->rlen > RM2_REPLY_MAX ||
            (s->rlen && s->rlen < RM_BUNDLE_HDR2 + RM_SET_PUB2 + RM_CSIG)) {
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

/* One read of the encrypted container (and the tag), from the package: the MAC over clear header || encrypted
 * container || encrypted sealed header, and d. With dec (pass 2), each chunk is also decrypted and handed to
 * sink(ctx, plain, m, offset). want: the tag as computed. */
typedef int (*env_sink)(void *ctx, const uint8_t *plain, size_t m, uint64_t off, char *err, size_t errlen);
static int env_pass(int fd, const char *pkg_path, uint64_t n, const uint8_t hdr[RM2_PKG_HDR],
                    const uint8_t *sealed_plain, const uint8_t *sealed_enc, const uint8_t keys[80], uint8_t *buf,
                    env_sink sink, void *ctx, uint8_t want[16], uint8_t d[64], char *err, size_t errlen)
{
    struct pnp_mac mac;
    struct pnp_keccak hs;
    struct pnp_chacha20 cc;
    int ret = -1;
    pnp_mac_init(&mac, keys + 32);
    sha3_512_init(&hs);
    env_stream(&cc, keys, 0);
    pnp_mac_feed(&mac, hdr, RM2_PKG_HDR);
    pnp_keccak_absorb(&hs, hdr, RM2_PKG_HDR);
    pnp_keccak_absorb(&hs, sealed_plain, RM2_SENDER);
    uint64_t body = n - 16, done = 0;
    while (done < body) {
        size_t m = body - done < CHUNK ? (size_t)(body - done) : CHUNK;
        if (pread_full(fd, buf, m, RM2_PKG_HDR + RM2_SEALED + done) < 0) {
            fail(err, errlen, "can't read", pkg_path);
            goto out;
        }
        pnp_mac_feed(&mac, buf, m);
        pnp_keccak_absorb(&hs, buf, m);
        if (sink) {
            pnp_chacha20_xor(&cc, buf, m);
            if (sink(ctx, buf, m, done, err, errlen) < 0)
                goto out;
        }
        done += m;
    }
    pnp_mac_feed(&mac, sealed_enc, RM2_SEALED);
    pnp_mac_final(&mac, want);
    pnp_keccak_squeeze(&hs, d, 64);
    ret = 0;
out:
    explicit_bzero(&mac, sizeof mac);
    explicit_bzero(&cc, sizeof cc);
    pnp_keccak_wipe(&hs);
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
    int fd = -1, kfd = -1, out_open = 0, ret = -1;
    struct pnp_out o;
    struct rm_pkg p;
    struct rm_bkey k;
    uint8_t *slot = malloc(RM_SLOT2), *buf = malloc(CHUNK), *sealed = malloc(RM2_SEALED), *sealed_enc = malloc(RM2_SEALED);
    uint8_t hdr[RM2_PKG_HDR], ss[4][32], xpk[PNP_X25519_LEN], keys[80], d[64], d2[64], tag[16], want[16], state;
    struct pnp_chacha20 cc;
    memset(&cc, 0, sizeof cc);
    memset(keys, 0, sizeof keys);
    if (!slot || !buf || !sealed || !sealed_enc) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (rm_pkg_peek(pkg_path, &p, err, errlen) < 0)
        goto out;
    if (p.ver != 2) {
        snprintf(err, errlen, "%s: a v1 package", pkg_path);
        goto out;
    }
    /* the private bundle: paired or drop, and the slot */
    if (rm_bkey_read(bkey_path, &k, NULL, 0, err, errlen) < 0)
        goto out;
    if (memcmp(k.id, p.bundle_id, RM_ID_LEN) || p.idx >= k.count || k.ver != 2) {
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
    kfd = open(bkey_path, O_RDONLY | O_CLOEXEC);
    fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    if (kfd < 0 || pread_full(kfd, &state, 1, base - k.count + p.idx) < 0 ||
        pread_full(kfd, slot, RM_SLOT2, base + (uint64_t)p.idx * RM_SLOT2) < 0) {
        fail(err, errlen, "can't read", bkey_path);
        goto out;
    }
    if (fd < 0 || pread_full(fd, hdr, RM2_PKG_HDR, 0) < 0 || pread_full(fd, sealed_enc, RM2_SEALED, RM2_PKG_HDR) < 0 ||
        pread_full(fd, tag, 16, RM2_PKG_HDR + RM2_SEALED + p.n - 16) < 0) {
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
    if (k.prot) {
        pnp_protect_stream(&cc, key, (int)p.idx + 1);
        pnp_chacha20_xor(&cc, slot, RM_SLOT2);
    }
    /* the four decapsulations, and the key */
    const uint8_t *mce_sk = slot + 96, *fr_sk = mce_sk + PNP_MCE_SK, *ml_sk = fr_sk + PNP_FRODO_SK;
    const uint8_t *x_sk = ml_sk + PNP_MLKEM_SK;
    const uint8_t *ct_mce = hdr + 28, *ct_fr = ct_mce + PNP_MCE_CT, *ct_ml = ct_fr + PNP_FRODO_CT;
    const uint8_t *epk = ct_ml + PNP_MLKEM_CT;
    pnp_mce_decaps(ss[0], ct_mce, mce_sk);
    pnp_frodo_decaps(ss[1], ct_fr, fr_sk);
    if (pnp_mlkem_decaps(ss[2], ct_ml, ml_sk) < 0) {
        snprintf(err, errlen, "%s: the key is damaged (or the passphrase was wrong)", bkey_path);
        goto out;
    }
    if (pnp_x25519(ss[3], x_sk, epk) < 0) {
        snprintf(err, errlen, "%s: its X25519 key is of low order (the shared secret would be zero): refused; "
                 "nothing was decrypted and the key was kept", pkg_path);
        goto out;
    }
    pnp_x25519_base(xpk, x_sk);
    if (combine2(keys, (const uint8_t(*)[32])ss, hdr, slot, xpk) < 0) {
        snprintf(err, errlen, "%s: unusable key (chance 2^-126)", pkg_path);
        goto out;
    }
    /* the sealed header: who claims to have sent it. A paired bundle's package must come from the identity the
     * bundle was made for, or nothing more is read. */
    memcpy(sealed, sealed_enc, RM2_SEALED);
    env_stream(&cc, keys, 1);
    pnp_chacha20_xor(&cc, sealed, RM2_SEALED);
    int kind;
    if (sender2_parse(sealed, &kind, &ei->sender, err, errlen) < 0) {
        char e2[256];
        snprintf(e2, sizeof e2, "%s", err);
        snprintf(err, errlen, "%s: %s, or not made with this bundle; nothing was decrypted and the key was kept",
                 pkg_path, e2);
        goto out;
    }
    if (!k.drop) {
        uint8_t fp[RM_FP_LEN];
        rm_id_fp(&ei->sender, fp);
        if (memcmp(fp, k.for_fp, RM_FP_LEN)) {
            snprintf(err, errlen, "%s isn't from the identity its bundle was made for (it names \"%s\"); nothing was "
                     "decrypted and the key was kept", pkg_path, ei->sender.label);
            goto out;
        }
    }
    /* pass 1: the tag, then the signature, over the encrypted container: nothing is decrypted yet */
    if (env_pass(fd, pkg_path, p.n, hdr, sealed, sealed_enc, keys, buf, NULL, NULL, want, d, err, errlen) < 0)
        goto out;
    for (int i = 0; i < 16; i++)
        tag[i] ^= keys[64 + i];
    if (pnp_mac_tag_cmp(tag, want) != 0) {
        snprintf(err, errlen, "%s: the integrity check failed (damaged, or not made with this bundle); nothing was "
                 "decrypted and the key was kept", pkg_path);
        goto out;
    }
    if (!rm_cverify(sealed + RM2_SENDER, CTX_PKG2, d, ei->sender.pk, ei->sender.ed_pk)) {
        snprintf(err, errlen, "%s: the signature in its sealed header doesn't match the sender it names (forged or "
                 "damaged); nothing was decrypted and the key was kept", pkg_path);
        goto out;
    }
    /* pass 2: decrypt into part files; placed only if the bytes read are the bytes checked */
    eo.n = p.n, eo.multi = kind == RM2_KIND_FILES, eo.verify = verify, eo.out_path = out_path, eo.pkg_path = pkg_path;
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
    if (env_pass(fd, pkg_path, p.n, hdr, sealed, sealed_enc, keys, buf, env_sink_fn, &eo, want, d2, err, errlen) < 0)
        goto out;
    if (pnp_mac_tag_cmp(tag, want) != 0 || memcmp(d, d2, sizeof d)) {
        snprintf(err, errlen, "%s changed while it was being decrypted; nothing was written and the key was kept",
                 pkg_path);
        goto out;
    }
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
    if (!verify && !k.drop && rm_bkey_destroy(bkey_path, &k, p.idx, err, errlen) < 0)
        ret = 0; /* decrypted; err says the key couldn't be destroyed */
out:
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
    if (slot)
        explicit_bzero(slot, RM_SLOT2);
    if (buf)
        explicit_bzero(buf, CHUNK);
    if (sealed)
        explicit_bzero(sealed, RM2_SEALED);
    free(slot);
    free(buf);
    free(sealed);
    free(sealed_enc);
    explicit_bzero(ss, sizeof ss);
    explicit_bzero(keys, sizeof keys);
    explicit_bzero(&cc, sizeof cc);
    return ret;
}
