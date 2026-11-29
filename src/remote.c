/* PNP Remote: identities, bundles and packages (remote.h). Computationally secure only.
 *
 * The key combiner: (cipher key 32 || MAC key 32 || tag pad 16) = SHAKE256("PNP Remote v1" || ss_McEliece ||
 * ss_FrodoKEM || ss_ML-KEM || the package header (bundle ID, index, all three ciphertexts, n) || SHA3-256 of each
 * public key). Every secret and every ciphertext and key goes in, so recovering it needs all three KEMs broken.
 * The body is ChaCha20 (nonce 0: each key encrypts one package), encrypt-then-MAC with pnp's Wegman-Carter MAC
 * (mac.c) over header || ciphertext, its tag XORed with the tag pad. The sender signs SHA3-512 of everything
 * before the signature with SLH-DSA; the bundle's owner signs the bundle the same way. */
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

/* ---- identities ---- */

int rm_id_new(struct rm_id *id, const char *label, struct pnp_rng *rng, char *err, size_t errlen)
{
    size_t ll = strlen(label);
    if (ll == 0 || ll > RM_LABEL_MAX) {
        snprintf(err, errlen, "a name of 1 to %d bytes is needed", RM_LABEL_MAX);
        return -1;
    }
    memset(id, 0, sizeof *id);
    memcpy(id->label, label, ll);
    id->created = grp_today(0);
    uint8_t seeds[3 * PNP_SLH_N];
    if (pnp_rng_fill(rng, seeds, sizeof seeds, err, errlen) < 0)
        return -1;
    pnp_slh_keygen(id->pk, id->sk, seeds);
    explicit_bzero(seeds, sizeof seeds);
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

int rm_id_write_pub(const struct rm_id *id, const char *path, int force, char *err, size_t errlen)
{
    uint8_t buf[RM_ID_PUB_LEN];
    memcpy(buf, RM_MAGIC_ID_PUB, RM_MAGIC_LEN);
    id_meta(buf + RM_MAGIC_LEN, id);
    memcpy(buf + RM_ID_META, id->pk, PNP_SLH_PK);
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
    memcpy(buf + off + RM_ID_META - RM_MAGIC_LEN, id->sk, PNP_SLH_SK);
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

int rm_id_read(struct rm_id *id, const char *path, rm_unlock_fn unlock, char *err, size_t errlen)
{
    uint8_t buf[RM_ID_PRIV_P_LEN + 1];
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
    size_t off = RM_MAGIC_LEN, klen;
    if (!memcmp(buf, RM_MAGIC_ID_PUB, RM_MAGIC_LEN) && n == RM_ID_PUB_LEN) {
        klen = PNP_SLH_PK;
    } else if (!memcmp(buf, RM_MAGIC_ID_PRIV, RM_MAGIC_LEN) && n == RM_ID_PRIV_LEN) {
        klen = PNP_SLH_SK;
    } else if (!memcmp(buf, RM_MAGIC_ID_PRIV_P, RM_MAGIC_LEN) && n == RM_ID_PRIV_P_LEN) {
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
        klen = PNP_SLH_SK;
    } else {
        snprintf(err, errlen, "%s isn't a pnp identity (or is from a newer pnp)", path);
        return -1;
    }
    const uint8_t *m = buf + off;
    id->created = (int32_t)get32(m);
    /* a NUL inside the name would make the name shown (and matched) shorter than the one stored, even empty */
    if (m[4] == 0 || m[4] > RM_LABEL_MAX || memchr(m + 5, 0, m[4])) {
        snprintf(err, errlen, "%s: damaged identity (name length)", path);
        explicit_bzero(buf, sizeof buf);
        return -1;
    }
    memcpy(id->label, m + 5, m[4]);
    const uint8_t *k = m + 5 + RM_LABEL_MAX;
    if (klen == PNP_SLH_SK) {
        memcpy(id->sk, k, PNP_SLH_SK);
        memcpy(id->pk, k + 2 * PNP_SLH_N, PNP_SLH_PK); /* SK.seed || SK.prf || PK.seed || PK.root */
        id->has_sk = 1;
    } else {
        memcpy(id->pk, k, PNP_SLH_PK);
    }
    explicit_bzero(buf, sizeof buf);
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

static uint64_t bundle_size(uint32_t count) { return RM_BUNDLE_HDR + (uint64_t)count * RM_SET_PUB + PNP_SLH_SIG; }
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

int rm_bundle_make(const char *pub_path, const char *priv_path, const struct rm_id *owner,
                   const uint8_t for_fp[RM_FP_LEN], uint32_t count, int32_t expires, const struct pnp_protect *pp,
                   const uint8_t *key, int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n),
                   char *err, size_t errlen)
{
    if (!owner->has_sk || count < 1 || count > RM_MAX_KEYS) {
        snprintf(err, errlen, "a bundle holds 1 to %d keys and needs the owner's private identity", RM_MAX_KEYS);
        return -1;
    }
    struct pnp_out pub, priv;
    int pub_open = 0, priv_open = 0, ret = -1;
    uint8_t *pk = malloc(RM_SET_PUB), *slot = malloc(RM_SLOT), *sig = malloc(PNP_SLH_SIG);
    uint8_t hdr[RM_BUNDLE_HDR], khdr[RM_BKEY_HDR + PNP_PROTECT_LEN], digest[64], seed[112], addrnd[PNP_SLH_N];
    struct pnp_keccak hs;
    if (!pk || !slot || !sig) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, RM_MAGIC_BUNDLE, RM_MAGIC_LEN);
    if (pnp_rng_fill(rng, hdr + 8, RM_ID_LEN, err, errlen) < 0)
        goto out;
    put32(hdr + 24, (uint32_t)grp_today(0));
    put32(hdr + 28, (uint32_t)expires);
    put32(hdr + 32, count);
    memcpy(hdr + 36, owner->pk, PNP_SLH_PK);
    hdr[100] = (uint8_t)strlen(owner->label);
    memcpy(hdr + 101, owner->label, strlen(owner->label));
    memcpy(hdr + 165, for_fp, RM_FP_LEN);

    size_t klen = RM_BKEY_HDR + (pp ? PNP_PROTECT_LEN : 0);
    memset(khdr, 0, sizeof khdr);
    memcpy(khdr, pp ? RM_MAGIC_BKEY_P : RM_MAGIC_BKEY, RM_MAGIC_LEN);
    memcpy(khdr + 8, hdr + 8, RM_ID_LEN);
    put32(khdr + 24, count);
    put32(khdr + 28, (uint32_t)expires);
    memcpy(khdr + 32, for_fp, RM_FP_LEN);
    if (pp)
        pnp_protect_encode(pp, khdr + RM_BKEY_HDR);

    if (pnp_out_open(&priv, priv_path, 0600, err, errlen) < 0)
        goto out;
    priv_open = 1;
    if (pnp_out_open(&pub, pub_path, 0644, err, errlen) < 0)
        goto out;
    pub_open = 1;
    sha3_512_init(&hs);
    pnp_keccak_absorb(&hs, hdr, sizeof hdr);
    if (pnp_write_all(pub.fd, hdr, sizeof hdr) < 0 || pnp_write_all(priv.fd, khdr, klen) < 0)
        goto werr;
    memset(slot, 0, count < RM_SLOT ? count : RM_SLOT); /* the state bytes: all unused */
    for (uint32_t done = 0; done < count;) {
        uint32_t n = count - done < RM_SLOT ? count - done : RM_SLOT;
        if (pnp_write_all(priv.fd, slot, n) < 0)
            goto werr;
        done += n;
    }
    for (uint32_t i = 0; i < count; i++) {
        uint8_t *mce_pk = pk, *fr_pk = pk + PNP_MCE_PK, *ml_pk = fr_pk + PNP_FRODO_PK;
        uint8_t *mce_sk = slot + 96, *fr_sk = mce_sk + PNP_MCE_SK, *ml_sk = fr_sk + PNP_FRODO_SK;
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
        pnp_sha3_256(slot, mce_pk, PNP_MCE_PK);
        pnp_sha3_256(slot + 32, fr_pk, PNP_FRODO_PK);
        pnp_sha3_256(slot + 64, ml_pk, PNP_MLKEM_PK);
        if (pp) {
            struct pnp_chacha20 c;
            pnp_protect_stream(&c, key, (int)i + 1);
            pnp_chacha20_xor(&c, slot, RM_SLOT);
            explicit_bzero(&c, sizeof c);
        }
        pnp_keccak_absorb(&hs, pk, RM_SET_PUB);
        if (pnp_write_all(pub.fd, pk, RM_SET_PUB) < 0 || pnp_write_all(priv.fd, slot, RM_SLOT) < 0)
            goto werr;
        if (progress)
            progress(i + 1, count);
    }
    pnp_keccak_squeeze(&hs, digest, sizeof digest);
    if (pnp_rng_fill(rng, addrnd, sizeof addrnd, err, errlen) < 0)
        goto out;
    pnp_slh_sign(sig, digest, sizeof digest, (const uint8_t *)CTX_BUNDLE, sizeof CTX_BUNDLE - 1, owner->sk, addrnd);
    if (pnp_write_all(pub.fd, sig, PNP_SLH_SIG) < 0)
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
        explicit_bzero(slot, RM_SLOT);
    free(pk);
    free(slot);
    free(sig);
    explicit_bzero(seed, sizeof seed);
    return ret;
}

int rm_bundle_read(const char *path, struct rm_bundle *b, char *err, size_t errlen)
{
    uint8_t hdr[RM_BUNDLE_HDR], digest[64];
    uint8_t *sig = NULL;
    int ret = -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "can't open", path);
    struct stat st;
    if (fstat(fd, &st) < 0 || pread_full(fd, hdr, sizeof hdr, 0) < 0 || memcmp(hdr, RM_MAGIC_BUNDLE, RM_MAGIC_LEN)) {
        snprintf(err, errlen, "%s isn't a pnp key bundle", path);
        goto out;
    }
    memset(b, 0, sizeof *b);
    memcpy(b->id, hdr + 8, RM_ID_LEN);
    b->created = (int32_t)get32(hdr + 24);
    b->expires = (int32_t)get32(hdr + 28);
    b->count = get32(hdr + 32);
    memcpy(b->owner_pk, hdr + 36, PNP_SLH_PK);
    if (b->count < 1 || b->count > RM_MAX_KEYS || hdr[100] == 0 || hdr[100] > RM_LABEL_MAX ||
        memchr(hdr + 101, 0, hdr[100]) || (uint64_t)st.st_size != bundle_size(b->count)) {
        snprintf(err, errlen, "%s: a damaged or incomplete bundle", path);
        goto out;
    }
    memcpy(b->owner_label, hdr + 101, hdr[100]);
    memcpy(b->for_fp, hdr + 165, RM_FP_LEN);
    sig = malloc(PNP_SLH_SIG);
    uint64_t signed_len = (uint64_t)st.st_size - PNP_SLH_SIG;
    if (!sig || hash_prefix(fd, signed_len, digest) < 0 || pread_full(fd, sig, PNP_SLH_SIG, signed_len) < 0) {
        fail(err, errlen, "can't read", path);
        goto out;
    }
    if (!pnp_slh_verify(sig, PNP_SLH_SIG, digest, sizeof digest, (const uint8_t *)CTX_BUNDLE, sizeof CTX_BUNDLE - 1,
                        b->owner_pk)) {
        snprintf(err, errlen, "%s: its owner's signature doesn't match (damaged or altered)", path);
        goto out;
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
    if (!memcmp(hdr, RM_MAGIC_BKEY_P, RM_MAGIC_LEN))
        k->prot = 1;
    else if (memcmp(hdr, RM_MAGIC_BKEY, RM_MAGIC_LEN)) {
        snprintf(err, errlen, "%s isn't a pnp private bundle", path);
        goto out;
    }
    memcpy(k->id, hdr + 8, RM_ID_LEN);
    k->count = get32(hdr + 24);
    k->expires = (int32_t)get32(hdr + 28);
    memcpy(k->for_fp, hdr + 32, RM_FP_LEN);
    if (k->count < 1 || k->count > RM_MAX_KEYS ||
        (uint64_t)st.st_size != bkey_slots_at(k->count, k->prot) + (uint64_t)k->count * RM_SLOT) {
        snprintf(err, errlen, "%s: a damaged or incomplete private bundle", path);
        goto out;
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

int rm_pkg_encrypt(const char *in_path, const char *out_path, const char *bundle_path, const struct rm_bundle *b,
                   uint32_t idx, const struct rm_id *sender, uint64_t size, int force, struct pnp_rng *rng,
                   char *err, size_t errlen)
{
    int in = -1, bfd = -1, out_open = 0, ret = -1;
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
    if (!sender->has_sk || idx >= b->count) {
        snprintf(err, errlen, "no such key in the bundle, or no private identity to sign with");
        goto out;
    }
    in = open(in_path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (in < 0 || fstat(in, &st) < 0) {
        fail(err, errlen, "can't open", in_path);
        goto out;
    }
    if (!S_ISREG(st.st_mode)) {
        snprintf(err, errlen, "%s isn't a regular file", in_path);
        goto out;
    }
    uint64_t len = (uint64_t)st.st_size, n = size ? size : auto_size(len);
    if (n < len + 24 || n > RM_PKG_MAX_N) {
        snprintf(err, errlen, "%s doesn't fit: a remote package holds at most n - 24 bytes, n at most 256 GiB",
                 in_path);
        goto out;
    }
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
    memcpy(hdr, RM_MAGIC_PKG, RM_MAGIC_LEN);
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
        while (p < m && copied < len) {
            size_t want = m - p < len - copied ? m - p : (size_t)(len - copied);
            ssize_t r = read(in, buf + p, want);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0) {
                fail(err, errlen, "can't read", in_path);
                goto out;
            }
            p += (size_t)r, copied += (uint64_t)r;
        }
        memset(buf + p, 0, m - p); /* padding */
        pnp_chacha20_xor(&cc, buf, m);
        pnp_mac_feed(&mac, buf, m);
        pnp_keccak_absorb(&hs, buf, m);
        if (pnp_write_all(o.fd, buf, m) < 0)
            goto werr;
        done += m;
    }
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
    if (pnp_out_commit(&o, force, err, errlen) < 0)
        goto out;
    ret = 0;
    goto out;
werr:
    fail(err, errlen, "can't write", out_path);
out:
    if (out_open)
        pnp_out_discard(&o);
    if (in >= 0)
        close(in);
    if (bfd >= 0)
        close(bfd);
    if (buf)
        explicit_bzero(buf, CHUNK);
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
    int ok = fstat(fd, &st) == 0 && pread_full(fd, h, sizeof h, 0) == 0 && !memcmp(h, RM_MAGIC_PKG, RM_MAGIC_LEN) &&
             pread_full(fd, nb, 8, RM_PKG_HDR - 8) == 0;
    close(fd);
    if (!ok) {
        snprintf(err, errlen, "%s isn't a pnp remote package", path);
        return -1;
    }
    memcpy(p->bundle_id, h + 8, RM_ID_LEN);
    p->idx = get32(h + 24);
    p->n = get64(nb);
    if (p->n < RM_PKG_MIN_N || p->n > RM_PKG_MAX_N || (uint64_t)st.st_size != RM_PKG_HDR + p->n + PNP_SLH_SIG) {
        snprintf(err, errlen, "%s: a damaged or incomplete remote package", path);
        return -1;
    }
    return 0;
}

/* overwrites slot idx of the private bundle with zeros, then marks it spent; each step fsynced */
static int destroy_slot(const char *path, const struct rm_bkey *k, uint32_t idx, char *err, size_t errlen)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "the key was used but couldn't be destroyed: can't open", path);
    uint8_t *z = calloc(1, RM_SLOT), one = 1;
    uint64_t base = bkey_slots_at(k->count, k->prot);
    int ok = z && pwrite(fd, z, RM_SLOT, (off_t)(base + (uint64_t)idx * RM_SLOT)) == (ssize_t)RM_SLOT &&
             fsync(fd) == 0 && pwrite(fd, &one, 1, (off_t)(base - k->count + idx)) == 1 && fsync(fd) == 0;
    free(z);
    close(fd);
    if (!ok)
        return fail(err, errlen, "the key was used but couldn't be destroyed in", path);
    return 0;
}

int rm_pkg_decrypt(const char *pkg_path, const char *bkey_path, const uint8_t sender_pk[PNP_SLH_PK],
                   const uint8_t *key, const char *out_path, int force, int verify, char *err, size_t errlen)
{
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
    fd = open(pkg_path, O_RDONLY | O_CLOEXEC);
    uint64_t signed_len = RM_PKG_HDR + p.n;
    /* the sender's signature first: nothing else is done for a package the expected sender didn't sign */
    if (fd < 0 || hash_prefix(fd, signed_len, digest) < 0 || pread_full(fd, sig, PNP_SLH_SIG, signed_len) < 0 ||
        pread_full(fd, hdr, RM_PKG_HDR, 0) < 0) {
        fail(err, errlen, "can't read", pkg_path);
        goto out;
    }
    if (!pnp_slh_verify(sig, PNP_SLH_SIG, digest, sizeof digest, (const uint8_t *)CTX_PKG, sizeof CTX_PKG - 1,
                        sender_pk)) {
        snprintf(err, errlen, "%s isn't signed by the identity its bundle was made for (forged, altered or "
                 "damaged); nothing was decrypted", pkg_path);
        goto out;
    }
    /* the slot */
    if (rm_bkey_read(bkey_path, &k, NULL, 0, err, errlen) < 0)
        goto out;
    if (memcmp(k.id, p.bundle_id, RM_ID_LEN) || p.idx >= k.count) {
        snprintf(err, errlen, "%s isn't the private bundle for %s", bkey_path, pkg_path);
        goto out;
    }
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
    if (!verify) {
        if (pnp_out_open(&o, out_path, 0600, err, errlen) < 0)
            goto out;
        out_open = 1;
    }
    uint8_t nonce[12] = {0};
    pnp_chacha20_init(&cc, keys, nonce);
    pnp_mac_init(&mac, keys + 32);
    pnp_mac_feed(&mac, hdr, sizeof hdr);
    uint64_t body = p.n - 16, done = 0, len = 0, written = 0;
    while (done < body) {
        size_t m = body - done < CHUNK ? (size_t)(body - done) : CHUNK, start = 0;
        if (pread_full(fd, buf, m, RM_PKG_HDR + done) < 0) {
            fail(err, errlen, "can't read", pkg_path);
            goto out;
        }
        pnp_mac_feed(&mac, buf, m);
        pnp_chacha20_xor(&cc, buf, m);
        if (done == 0) {
            len = get64(buf);
            if (len > p.n - 24)
                len = 0; /* forged: the tag check below fails; nothing is written meanwhile */
            start = 8;
        }
        size_t w = written < len ? (size_t)(len - written < m - start ? len - written : m - start) : 0;
        if (w && !verify && pnp_write_all(o.fd, buf + start, w) < 0) {
            fail(err, errlen, "can't write", out_path);
            goto out;
        }
        written += w;
        done += m;
    }
    pnp_mac_final(&mac, want);
    if (pread_full(fd, tag, 16, RM_PKG_HDR + body) < 0) {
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
    if (!verify) {
        if (pnp_out_commit(&o, force, err, errlen) < 0)
            goto out;
        pnp_sync_dir(out_path);
    }
    ret = 0;
    err[0] = 0;
    if (!verify && destroy_slot(bkey_path, &k, p.idx, err, errlen) < 0)
        ret = 0; /* decrypted; err says the key couldn't be destroyed */
out:
    if (out_open)
        pnp_out_discard(&o);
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
