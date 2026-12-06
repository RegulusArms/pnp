/* The cross-check build's second opinion (xcheck.h): liboqs and OpenSSL redo what pnp's own code did for PNP Remote,
 * from their own results wherever they can (a layer's keys come from liboqs's shared secrets, not pnp's), and any
 * difference stops the run. Compiled only with -DPNP_XCHECK (make xcheck), never into pnp itself.
 *
 * In the layer processes a difference is returned as an error (the main process then stops and writes nothing); in
 * the main process (digests, signatures, key generation) xc_die stops pnp-xcheck at once. Test builds can make pnp's
 * side of one comparison look wrong (PNP_TEST_XCHECK_BREAK=NAME), to show each comparison can fail. */
#ifdef PNP_XCHECK
#define _GNU_SOURCE
#include "xcheck.h"

#include "rlayer.h"

#include <oqs/oqs.h>
#include <openssl/core_names.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

_Static_assert(sizeof(((struct xc_layer *)0)->sealed) >= RM_SEALED, "xc_layer.sealed holds a sealed header");
_Static_assert(sizeof(((struct xc_layer *)0)->hdr) >= RM_PKG_HDR, "xc_layer.hdr holds a clear header");
_Static_assert(sizeof(((struct xc_layer *)0)->keys) == RL_BIND_LEN - RM_PKH, "xc_layer.keys: sntrup1277's and P-384's");

__extension__ typedef unsigned __int128 u128;
static const char *const ROLE[2] = {"inner", "outer"};
static EVP_MAC *blake2bmac;
static EVP_SIGNATURE *slh_sig, *mldsa_sig;
static EC_GROUP *p384;
static const char SLH[] = "SLH-DSA-SHAKE-256s", MLDSA[] = "ML-DSA-87";

/* pnp's value against the reference; test builds can make pnp's look different (PNP_TEST_XCHECK_BREAK=what) */
static int differs(const char *what, const void *pnp, const void *ref, size_t n)
{
#ifdef PNP_TEST
    const char *b = getenv("PNP_TEST_XCHECK_BREAK");
    if (b && !strcmp(b, what))
        return 1;
#else
    (void)what;
#endif
    return memcmp(pnp, ref, n) != 0;
}

static int disagree(char *err, size_t errlen, const char *what, int role)
{
    snprintf(err, errlen, "cross-check failed: the %s layer's %s from pnp's code and from liboqs/OpenSSL differ; "
             "pnp-xcheck stops, nothing was written", ROLE[role], what);
    return -1;
}

void xc_die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "pnp: cross-check failed: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, ": pnp's code and liboqs/OpenSSL differ, so pnp-xcheck stops here (anything half-written stays "
            "under a hidden part-file name)\n");
    va_end(ap);
    _exit(70);
}

/* ---------------------------------------------------------------- set-up */

static const uint8_t *replay;
static size_t replay_n, replay_at;
static int replay_short;
/* liboqs's random bytes: the ones pnp drew, in the same order */
static void oqs_replay(uint8_t *out, size_t n)
{
    if (replay_at + n > replay_n) {
        replay_short = 1;
        memset(out, 0, n);
        return;
    }
    memcpy(out, replay + replay_at, n);
    replay_at += n;
}
static void replay_from(const uint8_t *b, size_t n)
{
    replay = b, replay_n = n, replay_at = 0, replay_short = 0;
}
static int replay_done(void) { return !replay_short && replay_at == replay_n; }

void xc_init(void)
{
    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);
    OQS_init();
    OQS_randombytes_custom_algorithm(oqs_replay);
    blake2bmac = EVP_MAC_fetch(NULL, "BLAKE2BMAC", NULL);
    slh_sig = EVP_SIGNATURE_fetch(NULL, SLH, NULL);
    mldsa_sig = EVP_SIGNATURE_fetch(NULL, MLDSA, NULL);
    p384 = EC_GROUP_new_by_curve_name(NID_secp384r1);
    /* everything used later, fetched now: the sandbox may refuse to load anything from disk afterwards */
    EVP_MD *md[] = {EVP_MD_fetch(NULL, "SHA3-256", NULL), EVP_MD_fetch(NULL, "SHA3-512", NULL),
                    EVP_MD_fetch(NULL, "SHA512", NULL), EVP_MD_fetch(NULL, "SHA384", NULL),
                    EVP_MD_fetch(NULL, "SHAKE256", NULL), EVP_MD_fetch(NULL, "BLAKE2B-512", NULL)};
    EVP_CIPHER *cc = EVP_CIPHER_fetch(NULL, "ChaCha20", NULL);
    EVP_KEYMGMT *km[] = {EVP_KEYMGMT_fetch(NULL, "EC", NULL), EVP_KEYMGMT_fetch(NULL, MLDSA, NULL),
                         EVP_KEYMGMT_fetch(NULL, SLH, NULL)};
    int ok = blake2bmac && slh_sig && mldsa_sig && p384 && cc;
    for (size_t i = 0; i < sizeof md / sizeof *md; i++)
        ok &= md[i] != NULL; /* kept: fetched algorithms stay cached for the process (and its children) */
    for (size_t i = 0; i < sizeof km / sizeof *km; i++)
        ok &= km[i] != NULL;
    if (!ok || !OQS_KEM_alg_is_enabled(OQS_KEM_alg_classic_mceliece_8192128) ||
        !OQS_KEM_alg_is_enabled(OQS_KEM_alg_frodokem_1344_shake) || !OQS_KEM_alg_is_enabled(OQS_KEM_alg_ml_kem_1024)) {
        fprintf(stderr, "pnp-xcheck: OpenSSL 3.5 or newer (BLAKE2BMAC, SLH-DSA, ML-DSA-87, P-384, ChaCha20) and liboqs "
                "with Classic McEliece 8192128, FrodoKEM-1344-SHAKE and ML-KEM-1024 are needed\n");
        exit(1);
    }
}

const char *xc_versions(void)
{
    static char v[128];
    snprintf(v, sizeof v, "liboqs %s, %s", OQS_VERSION_TEXT, OpenSSL_version(OPENSSL_VERSION));
    return v;
}

/* ---------------------------------------------------------------- OpenSSL helpers */

static void digest(const char *name, uint8_t *out, size_t outlen, const void *a, size_t an, const void *b, size_t bn)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
    EVP_DigestInit_ex(c, md, NULL);
    EVP_DigestUpdate(c, a, an);
    if (bn)
        EVP_DigestUpdate(c, b, bn);
    if (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF)
        EVP_DigestFinalXOF(c, out, outlen);
    else
        EVP_DigestFinal_ex(c, out, NULL);
    EVP_MD_free(md);
    EVP_MD_CTX_free(c);
}

static EVP_MAC_CTX *b2mac_new(const uint8_t *key, size_t keylen, size_t outlen)
{
    EVP_MAC_CTX *c = EVP_MAC_CTX_new(blake2bmac);
    OSSL_PARAM p[] = {OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &outlen), OSSL_PARAM_construct_end()};
    EVP_MAC_init(c, key, keylen, p);
    return c;
}
static void b2mac(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen, const void *m, size_t n)
{
    EVP_MAC_CTX *c = b2mac_new(key, keylen, outlen);
    size_t got;
    EVP_MAC_update(c, m, n);
    EVP_MAC_final(c, out, &got, outlen);
    EVP_MAC_CTX_free(c);
}

/* P-384 by OpenSSL's EC_POINT functions (OpenSSL's EVP import doesn't derive a public key from a private one):
 * q = sk x base (base NULL: the generator), as a compressed point, or its x-coordinate (ECDH). -1 if base doesn't
 * decode to a point on the curve, sk isn't in [1, n-1], or the result is the point at infinity. */
static int p384_mul(uint8_t *out, int xonly, const uint8_t sk[PNP_P384_SK], const uint8_t *base)
{
    BN_CTX *bc = BN_CTX_new();
    BIGNUM *d = BN_bin2bn(sk, PNP_P384_SK, NULL), *x = BN_new();
    EC_POINT *b = base ? EC_POINT_new(p384) : NULL, *q = EC_POINT_new(p384);
    int ok = bc && d && x && q && (!base || b) && !BN_is_zero(d) && BN_cmp(d, EC_GROUP_get0_order(p384)) < 0 &&
             (!base || EC_POINT_oct2point(p384, b, base, PNP_P384_PK, bc) == 1) &&
             EC_POINT_mul(p384, q, base ? NULL : d, b, base ? d : NULL, bc) == 1 && !EC_POINT_is_at_infinity(p384, q);
    if (ok && xonly)
        ok = EC_POINT_get_affine_coordinates(p384, q, x, NULL, bc) == 1 && BN_bn2binpad(x, out, PNP_P384_SS) == 48;
    else if (ok)
        ok = EC_POINT_point2oct(p384, q, POINT_CONVERSION_COMPRESSED, out, PNP_P384_PK, bc) == PNP_P384_PK;
    BN_clear_free(d);
    BN_free(x);
    EC_POINT_free(b);
    EC_POINT_clear_free(q);
    BN_CTX_free(bc);
    return ok ? 0 : -1;
}
static int p384_pub(uint8_t pk[PNP_P384_PK], const uint8_t sk[PNP_P384_SK]) { return p384_mul(pk, 0, sk, NULL); }
static int p384_ecdh(uint8_t ss[PNP_P384_SS], const uint8_t sk[PNP_P384_SK], const uint8_t pk[PNP_P384_PK])
{
    return p384_mul(ss, 1, sk, pk);
}

/* ---------------------------------------------------------------- the one-time MAC by double-and-add */

static const u128 P = ((u128)1 << 127) - 1;
static u128 addm(u128 a, u128 b)
{
    u128 r = a + b;
    return r >= P ? r - P : r;
}
static u128 mulm(u128 a, u128 b)
{
    u128 r = 0;
    for (int i = 126; i >= 0; i--) {
        r = addm(r, r);
        if ((b >> i) & 1)
            r = addm(r, a);
    }
    return r;
}
static u128 le(const uint8_t *b, int n)
{
    u128 v = 0;
    for (int i = 0; i < n; i++)
        v |= (u128)b[i] << (8 * i);
    return v;
}
struct dmac {
    u128 acc, k;
    uint8_t blk[8];
    int nb;
    uint64_t total;
};
static void dmac_init(struct dmac *m, const uint8_t key[32])
{
    memset(m, 0, sizeof *m);
    m->k = le(key, 16);
}
static void dmac_feed(struct dmac *m, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        m->blk[m->nb++] = b[i];
        m->total++;
        if (m->nb == 8) {
            m->acc = mulm(addm(m->acc, le(m->blk, 8)), m->k);
            m->nb = 0;
        }
    }
}
static void dmac_final(struct dmac *m, const uint8_t key[32], const uint8_t pad[16], uint8_t tag[16])
{
    if (m->nb) {
        memset(m->blk + m->nb, 0, (size_t)(8 - m->nb));
        m->acc = mulm(addm(m->acc, le(m->blk, 8)), m->k);
    }
    m->acc = mulm(addm(m->acc, (u128)m->total), m->k);
    u128 t = addm(m->acc, le(key + 16, 16));
    for (int i = 0; i < 16; i++)
        tag[i] = (uint8_t)(t >> (8 * i)) ^ pad[i];
}

/* ---------------------------------------------------------------- the layers */

void xc_rec_init(struct xc_rec *r) { memset(r, 0, sizeof *r); }
void xc_rec_add(struct xc_rec *r, const uint8_t *b, size_t n)
{
    if (r->n + n > sizeof r->b) {
        r->over = 1;
        return;
    }
    memcpy(r->b + r->n, b, n);
    r->n += n;
}
void xc_rec_wipe(struct xc_rec *r) { OPENSSL_cleanse(r, sizeof *r); }


int xc_encaps(struct xc_layer *x, int role, const uint8_t *pks, const struct xc_rec *rec, const uint8_t *cts,
              const uint8_t *ss, char *err, size_t errlen)
{
    static uint8_t ct[PNP_FRODO_CT];
    if (rec->over)
        return disagree(err, errlen, "random bytes (too many to record)", role);
    replay_from(rec->b, rec->n);
    if (role == RL_INNER) {
        if (OQS_KEM_frodokem_1344_shake_encaps(ct, x->ss[0], pks) != OQS_SUCCESS ||
            differs("encaps-frodo", cts, ct, PNP_FRODO_CT) || differs("encaps-frodo", ss, x->ss[0], 32))
            return disagree(err, errlen, "FrodoKEM encapsulation", role);
        if (OQS_KEM_ml_kem_1024_encaps(ct, x->ss[1], pks + PNP_FRODO_PK) != OQS_SUCCESS ||
            differs("encaps-mlkem", cts + PNP_FRODO_CT, ct, PNP_MLKEM_CT) || differs("encaps-mlkem", ss + 48, x->ss[1], 32))
            return disagree(err, errlen, "ML-KEM encapsulation", role);
        if (replay_short || replay_n - replay_at != PNP_HQC_ENCAPS_RND) /* what's left: HQC's m || salt */
            return disagree(err, errlen, "random bytes used", role);
        memcpy(x->ss[2], ss + 96, 32); /* HQC: pnp's own (xcheck.h) */
        digest("SHA3-256", x->pkh[1], 32, pks, PNP_FRODO_PK, NULL, 0);
        digest("SHA3-256", x->pkh[2], 32, pks + PNP_FRODO_PK, PNP_MLKEM_PK, NULL, 0);
        digest("SHA3-256", x->pkh[3], 32, pks + PNP_FRODO_PK + PNP_MLKEM_PK, PNP_HQC_PK, NULL, 0);
    } else {
        if (OQS_KEM_classic_mceliece_8192128_encaps(ct, x->ss[0], pks) != OQS_SUCCESS ||
            differs("encaps-mceliece", cts, ct, PNP_MCE_CT) || differs("encaps-mceliece", ss, x->ss[0], 32))
            return disagree(err, errlen, "Classic McEliece encapsulation", role);
        if (replay_short || replay_n - replay_at != PNP_P384_SK)
            return disagree(err, errlen, "random bytes used", role);
        const uint8_t *esk = rec->b + replay_at, *ppk = pks + PNP_MCE_PK + PNP_SNTRUP1277_PK;
        uint8_t epk[PNP_P384_PK];
        memcpy(x->keys, pks + PNP_MCE_PK, sizeof x->keys);
        if (p384_pub(epk, esk) < 0 || p384_ecdh(x->ss[2], esk, ppk) < 0 ||
            differs("encaps-p384", cts + PNP_MCE_CT + PNP_SNTRUP1277_CT, epk, PNP_P384_PK) ||
            differs("encaps-p384", ss + 96, x->ss[2], PNP_P384_SS))
            return disagree(err, errlen, "ECDH P-384 exchange", role);
        memcpy(x->ss[1], ss + 48, 32); /* sntrup1277: pnp's own (xcheck.h) */
        digest("SHA3-256", x->pkh[0], 32, pks, PNP_MCE_PK, NULL, 0);
        x->have_keys = 1;
    }
    x->have_ss = x->have_pkh = 1;
    return 0;
}

int xc_decaps(struct xc_layer *x, int role, const uint8_t *sks, const uint8_t *hdr, const uint8_t *pkh,
              const uint8_t *ss, char *err, size_t errlen)
{
    uint8_t h[32];
    if (role == RL_INNER) {
        /* the slot's pkh against the public keys inside the private keys (FrodoKEM's sk holds pk at 32; ML-KEM's
         * holds ek at 1536) */
        digest("SHA3-256", h, 32, sks + 32, PNP_FRODO_PK, NULL, 0);
        if (differs("pkh-frodo", pkh + 32, h, 32))
            return disagree(err, errlen, "FrodoKEM public key hash", role);
        digest("SHA3-256", h, 32, sks + PNP_FRODO_SK + 1536, PNP_MLKEM_PK, NULL, 0);
        if (differs("pkh-mlkem", pkh + 64, h, 32))
            return disagree(err, errlen, "ML-KEM public key hash", role);
        if (OQS_KEM_frodokem_1344_shake_decaps(x->ss[0], hdr + RM_H_FR, sks) != OQS_SUCCESS ||
            differs("decaps-frodo", ss, x->ss[0], 32))
            return disagree(err, errlen, "FrodoKEM decapsulation", role);
        if (OQS_KEM_ml_kem_1024_decaps(x->ss[1], hdr + RM_H_ML, sks + PNP_FRODO_SK) != OQS_SUCCESS ||
            differs("decaps-mlkem", ss + 48, x->ss[1], 32))
            return disagree(err, errlen, "ML-KEM decapsulation", role);
        memcpy(x->ss[2], ss + 96, 32); /* HQC: pnp's own (xcheck.h); its private key is a seed, so its pkh has no
                                        * public key to be checked against here */
    } else {
        /* pnp's McEliece private key keeps the support, liboqs's keeps control bits: liboqs makes its own from the
         * delta pnp stored (the seed of the attempt that succeeded), and its public key must hash to the slot's */
        uint8_t *pk = malloc(PNP_MCE_PK), *sk = malloc(OQS_KEM_classic_mceliece_8192128_length_secret_key);
        int ok = pk && sk;
        if (ok) {
            replay_from(sks, 32);
            ok = OQS_KEM_classic_mceliece_8192128_keypair(pk, sk) == OQS_SUCCESS && replay_done();
        }
        if (ok) {
            digest("SHA3-256", h, 32, pk, PNP_MCE_PK, NULL, 0);
            ok = !differs("pkh-mceliece", pkh, h, 32) &&
                 OQS_KEM_classic_mceliece_8192128_decaps(x->ss[0], hdr + RM_H_MCE, sk) == OQS_SUCCESS &&
                 !differs("decaps-mceliece", ss, x->ss[0], 32);
        }
        if (sk)
            OPENSSL_cleanse(sk, OQS_KEM_classic_mceliece_8192128_length_secret_key);
        free(pk);
        free(sk);
        if (!ok)
            return disagree(err, errlen, "Classic McEliece decapsulation", role);
        /* the private keys after McEliece's: sntrup1277's (its public key at 2 x 320: after f and 1/g), then the
         * P-384 scalar */
        const uint8_t *nsk = sks + PNP_MCE_SK, *psk = nsk + PNP_SNTRUP1277_SK;
        if (p384_ecdh(x->ss[2], psk, hdr + RM_H_EPK) < 0 || p384_pub(x->keys + PNP_SNTRUP1277_PK, psk) < 0 ||
            differs("decaps-p384", ss + 96, x->ss[2], PNP_P384_SS))
            return disagree(err, errlen, "ECDH P-384 exchange", role);
        memcpy(x->keys, nsk + 640, PNP_SNTRUP1277_PK);
        memcpy(x->ss[1], ss + 48, 32); /* sntrup1277: pnp's own (xcheck.h) */
        x->have_keys = 1;
    }
    x->have_ss = 1;
    return 0;
}

int xc_keys(struct xc_layer *x, int role, const uint8_t *hdr, const uint8_t *bind, const uint8_t *k, char *err,
            size_t errlen)
{
    const uint8_t *pkh = bind; /* SHA3-256 of McEliece's, FrodoKEM's, ML-KEM's and HQC's keys */
    if (!x->have_ss)
        return disagree(err, errlen, "secrets (none to check)", role);
    if (x->have_pkh && (role == RL_INNER ? differs("pkh", pkh + 32, x->pkh[1], 96) : differs("pkh", pkh, x->pkh[0], 32)))
        return disagree(err, errlen, "public key hashes", role);
    if (role == RL_INNER) {
        static uint8_t in[19 + 96 + RM_PKG_HDR + 96];
        size_t n = 0;
        memcpy(in, "PNP Remote v3 inner", 19), n = 19;
        memcpy(in + n, x->ss[0], 32), n += 32;
        memcpy(in + n, x->ss[1], 32), n += 32;
        memcpy(in + n, x->ss[2], 32), n += 32;
        memcpy(in + n, hdr, RM_PKG_HDR), n += RM_PKG_HDR;
        memcpy(in + n, pkh + 32, 96), n += 96;
        digest("SHAKE256", x->k, 128, in, n, NULL, 0);
        OPENSSL_cleanse(in, 19 + 96);
        x->k[47] &= 0x7f, x->k[63] &= 0x7f, x->k[95] &= 0x7f, x->k[111] &= 0x7f; /* mac_key_fix: k, s below 2^127 */
        if (differs("keys-inner", k, x->k, RL_IKEYS))
            return disagree(err, errlen, "keys (SHAKE256 combiner)", role);
    } else {
        if (!x->have_keys || differs("keys-bind", bind + RM_PKH, x->keys, sizeof x->keys))
            return disagree(err, errlen, "recipient's sntrup1277 and P-384 keys", role);
        static uint8_t in[19 + 112 + RM_PKG_HDR + 32 + sizeof x->keys];
        uint8_t prk[64];
        size_t n = 0;
        memcpy(in, "PNP Remote v3 outer", 19), n = 19;
        memcpy(in + n, x->ss[0], 32), n += 32;
        memcpy(in + n, x->ss[1], 32), n += 32;
        memcpy(in + n, x->ss[2], 48), n += 48;
        memcpy(in + n, hdr, RM_PKG_HDR), n += RM_PKG_HDR;
        memcpy(in + n, pkh, 32), n += 32;
        memcpy(in + n, x->keys, sizeof x->keys), n += sizeof x->keys;
        digest("BLAKE2B-512", prk, 64, in, n, NULL, 0);
        OPENSSL_cleanse(in, 19 + 112);
        static const char *const name[3] = {"stream", "tag", "sealed tag"};
        for (int i = 0; i < 3; i++)
            b2mac(x->k + 32 * i, 32, prk, 64, name[i], strlen(name[i]));
        OPENSSL_cleanse(prk, sizeof prk);
        if (differs("keys-outer", k, x->k, RL_OKEYS))
            return disagree(err, errlen, "keys (BLAKE2b combiner)", role);
    }
    memcpy(x->hdr, hdr, RM_PKG_HDR);
    OPENSSL_cleanse(x->ss, sizeof x->ss);
    x->have_ss = 0, x->keyed = 1;
    return 0;
}

/* the reference keystream, nonce 0 (the container) or 1 (the sealed header, fresh each time) */
static void ks_begin(struct xc_layer *x, int role, uint8_t nonce)
{
    if (role == RL_INNER) {
        uint8_t iv[16] = {0}; /* OpenSSL's ChaCha20 IV: LE32 block counter || the 12-byte nonce */
        iv[4] = nonce;
        if (!x->cc)
            x->cc = EVP_CIPHER_CTX_new();
        EVP_EncryptInit_ex(x->cc, EVP_chacha20(), NULL, x->k, iv);
    } else {
        x->ctr = 0, x->used = 64, x->nonce = nonce;
    }
}
static void ks_xor(struct xc_layer *x, int role, const uint8_t *in, uint8_t *out, size_t n)
{
    if (role == RL_INNER) {
        int ol;
        EVP_EncryptUpdate(x->cc, out, &ol, in, (int)n);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (x->used == 64) {
            uint8_t m[9];
            m[0] = x->nonce;
            for (int j = 0; j < 8; j++)
                m[1 + j] = (uint8_t)(x->ctr >> (8 * j));
            b2mac(x->blk, 64, x->k, 32, m, sizeof m);
            x->ctr++, x->used = 0;
        }
        out[i] = in[i] ^ x->blk[x->used++];
    }
}

static struct dmac imac; /* the inner layer's container MAC (one layer per process) */

void xc_layer_init(struct xc_layer *x) { memset(x, 0, sizeof *x); }

/* RL_RESET and RL_END (rlayer.c layer_wipe): OpenSSL's contexts freed, every key and state wiped */
void xc_layer_wipe(struct xc_layer *x)
{
    if (x->cc)
        EVP_CIPHER_CTX_free(x->cc);
    if (x->tag)
        EVP_MAC_CTX_free(x->tag);
    explicit_bzero(x, sizeof *x);
    explicit_bzero(&imac, sizeof imac);
}

static void tag_feed(struct xc_layer *x, int role, const uint8_t *b, size_t n)
{
    if (role == RL_INNER)
        dmac_feed(&imac, b, n);
    else
        EVP_MAC_update(x->tag, b, n);
}

void xc_begin(struct xc_layer *x, int role)
{
    ks_begin(x, role, 0);
    if (role == RL_INNER) {
        dmac_init(&imac, x->k + 32);
    } else {
        if (x->tag)
            EVP_MAC_CTX_free(x->tag);
        x->tag = b2mac_new(x->k + 32, 32, RL_TAG);
    }
    tag_feed(x, role, x->hdr, RM_PKG_HDR);
}

static uint8_t *scratch(size_t n)
{
    static uint8_t *b;
    static size_t have;
    if (n > have) {
        free(b);
        b = malloc(n);
        have = b ? n : 0;
    }
    return b;
}

int xc_chunk(struct xc_layer *x, int role, int op, const uint8_t *in, const uint8_t *out, size_t n, char *err,
             size_t errlen)
{
    uint8_t *ref = scratch(n);
    if (!ref || !x->keyed)
        return disagree(err, errlen, "state", role);
    if (op != RL_ENC)
        tag_feed(x, role, in, n);
    if (op != RL_MAC) {
        ks_xor(x, role, in, ref, n);
        if (differs(role == RL_INNER ? "stream-inner" : "stream-outer", out, ref, n))
            return disagree(err, errlen, role == RL_INNER ? "ChaCha20 keystream" : "BLAKE2b keystream", role);
    }
    if (op == RL_ENC)
        tag_feed(x, role, ref, n);
    return 0;
}

static void sealed_tag(struct xc_layer *x, int role, const uint8_t *enc, uint8_t t[16])
{
    if (role == RL_INNER) {
        struct dmac m;
        dmac_init(&m, x->k + 80);
        dmac_feed(&m, enc, RM_SEALED);
        dmac_final(&m, x->k + 80, x->k + 112, t);
    } else {
        b2mac(t, 16, x->k + 64, 32, enc, RM_SEALED);
    }
}

int xc_seal(struct xc_layer *x, int role, int op, const uint8_t *in, const uint8_t *out, char *err, size_t errlen)
{
    uint8_t *ref = scratch(RM_SEALED), t[16];
    if (!ref || !x->keyed)
        return disagree(err, errlen, "state", role);
    /* the container's stream is set aside: the sealed header has its own, nonce 1 */
    void *cc = x->cc;
    uint64_t ctr = x->ctr;
    uint8_t blk[64], n0 = x->nonce;
    unsigned used = x->used;
    memcpy(blk, x->blk, 64);
    x->cc = NULL;
    ks_begin(x, role, 1);
    ks_xor(x, role, in, ref, RM_SEALED);
    if (x->cc)
        EVP_CIPHER_CTX_free(x->cc);
    x->cc = cc, x->ctr = ctr, x->used = used, x->nonce = n0;
    memcpy(x->blk, blk, 64);
    if (differs(role == RL_INNER ? "seal-inner" : "seal-outer", out, ref, RM_SEALED))
        return disagree(err, errlen, "sealed-header encryption", role);
    const uint8_t *enc = op == RL_SEAL ? ref : in;
    sealed_tag(x, role, enc, t);
    if (differs(role == RL_INNER ? "stag-inner" : "stag-outer", op == RL_SEAL ? out + RM_SEALED : in + RM_SEALED,
                t, 16))
        return disagree(err, errlen, "sealed-header tag", role);
    memcpy(x->sealed, enc, RM_SEALED);
    x->have_sealed = 1;
    return 0;
}

int xc_final(struct xc_layer *x, int role, const uint8_t *tag, char *err, size_t errlen)
{
    uint8_t t[16];
    size_t got;
    if (!x->have_sealed)
        return disagree(err, errlen, "state", role);
    tag_feed(x, role, x->sealed, RM_SEALED);
    if (role == RL_INNER) {
        dmac_final(&imac, x->k + 32, x->k + 64, t);
    } else {
        EVP_MAC_final(x->tag, t, &got, 16);
        EVP_MAC_CTX_free(x->tag);
        x->tag = NULL;
    }
    if (differs(role == RL_INNER ? "tag-inner" : "tag-outer", tag, t, 16))
        return disagree(err, errlen, "container tag", role);
    return 0;
}

/* ---------------------------------------------------------------- the main process */

struct xdg {
    EVP_MD_CTX *a, *b;
};
void *xc_dg_new(void)
{
    struct xdg *g = malloc(sizeof *g);
    if (!g)
        xc_die("out of memory");
    g->a = EVP_MD_CTX_new(), g->b = EVP_MD_CTX_new();
    EVP_DigestInit_ex(g->a, EVP_sha3_512(), NULL);
    EVP_DigestInit_ex(g->b, EVP_sha512(), NULL);
    return g;
}
void xc_dg_update(void *p, const void *in, size_t n)
{
    struct xdg *g = p;
    EVP_DigestUpdate(g->a, in, n);
    EVP_DigestUpdate(g->b, in, n);
}
void xc_dg_final(void *p, const uint8_t d[128])
{
    struct xdg *g = p;
    uint8_t r[128];
    EVP_DigestFinal_ex(g->a, r, NULL);
    EVP_DigestFinal_ex(g->b, r + 64, NULL);
    EVP_MD_CTX_free(g->a);
    EVP_MD_CTX_free(g->b);
    free(g);
    if (differs("digest", d, r, 128))
        xc_die("the digests D (SHA3-512 || SHA-512)");
}

/* The fingerprint F (rm_fingerprint): SHAKE256(I, 32) || SHA-512(I)[:32], I = "PNP identity v3" || the keys */
static void fingerprint(uint8_t fp[64], const uint8_t *slh_pk, const uint8_t *ec_pk, const uint8_t *ml_pk)
{
    static const char dom[] = "PNP identity v3";
    uint8_t i[sizeof dom - 1 + PNP_SLH_PK + PNP_P384_PK + PNP_MLDSA_PK], h[64];
    size_t n = sizeof dom - 1;
    memcpy(i, dom, n);
    memcpy(i + n, slh_pk, PNP_SLH_PK), n += PNP_SLH_PK;
    memcpy(i + n, ec_pk, PNP_P384_PK), n += PNP_P384_PK;
    memcpy(i + n, ml_pk, PNP_MLDSA_PK), n += PNP_MLDSA_PK;
    digest("SHAKE256", fp, 32, i, n, NULL, 0);
    digest("SHA512", h, 64, i, n, NULL, 0);
    memcpy(fp + 32, h, 32);
}

/* part p's message: LEN8(label) || label || LEN8(ctx) || ctx || F || d (the whole of D for ECDSA and ML-DSA, its
 * SHA3-512 half for SLH-DSA), labels as docs/remote-format.md spells them */
static size_t part_input(uint8_t *x, int p, const char *ctx, const uint8_t fp[64], const uint8_t d[128])
{
    static const char *const label[3] = {
        "PNP composite v3 (ECDSA-P384 + ML-DSA-87 + SLH-DSA-SHAKE-256s): ECDSA-P384",
        "PNP composite v3 (ECDSA-P384 + ML-DSA-87 + SLH-DSA-SHAKE-256s): ML-DSA-87",
        "PNP composite v3 (ECDSA-P384 + ML-DSA-87 + SLH-DSA-SHAKE-256s): SLH-DSA-SHAKE-256s"};
    size_t ll = strlen(label[p]), cl = strlen(ctx), n = 0;
    x[n++] = (uint8_t)ll;
    memcpy(x + n, label[p], ll), n += ll;
    x[n++] = (uint8_t)cl;
    memcpy(x + n, ctx, cl), n += cl;
    memcpy(x + n, fp, 64), n += 64;
    memcpy(x + n, d, p == 2 ? 64 : 128);
    return n + (p == 2 ? 64 : 128);
}

/* ECDSA P-384 with SHA-384 by OpenSSL, and pnp's own rule on top: s at most n/2 (OpenSSL takes either) */
static int ecdsa_ok(const uint8_t sig[PNP_P384_SIG], const uint8_t pk[PNP_P384_PK], const uint8_t *m, size_t ml)
{
    OSSL_PARAM p[] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"P-384", 0),
                      OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pk, PNP_P384_PK),
                      OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *k = NULL;
    BIGNUM *r = BN_bin2bn(sig, 48, NULL), *s = BN_bin2bn(sig + 48, 48, NULL), *half = BN_new();
    ECDSA_SIG *es = ECDSA_SIG_new();
    unsigned char *der = NULL;
    int dl = -1, ok = kc && r && s && half && es && EVP_PKEY_fromdata_init(kc) == 1 &&
                      EVP_PKEY_fromdata(kc, &k, EVP_PKEY_PUBLIC_KEY, p) == 1 &&
                      BN_rshift1(half, EC_GROUP_get0_order(p384)) == 1 && BN_cmp(s, half) <= 0;
    if (ok && ECDSA_SIG_set0(es, r, s) == 1)
        r = s = NULL, dl = i2d_ECDSA_SIG(es, &der);
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    ok = ok && dl > 0 && mc && EVP_DigestVerifyInit_ex(mc, NULL, "SHA384", NULL, NULL, k, NULL) == 1 &&
         EVP_DigestVerify(mc, der, (size_t)dl, m, ml) == 1;
    EVP_MD_CTX_free(mc);
    OPENSSL_free(der);
    ECDSA_SIG_free(es);
    BN_free(r), BN_free(s), BN_free(half);
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(kc);
    return ok;
}

/* ML-DSA-87 and SLH-DSA by OpenSSL, the context string as FIPS 204's and 205's ctx */
static int fips_sig_ok(EVP_SIGNATURE *alg, const char *name, const uint8_t *pk, size_t pkl, const uint8_t *sig,
                       size_t sl, const char *ctx, const uint8_t *m, size_t ml)
{
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pk, pkl);
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
    OSSL_PARAM p[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, strlen(ctx)),
                      OSSL_PARAM_construct_end()};
    int ok = c && EVP_PKEY_verify_message_init(c, alg, p) == 1 && EVP_PKEY_verify(c, sig, sl, m, ml) == 1;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    return ok;
}

static int verify_all(const uint8_t *sig, const char *ctx, const uint8_t d[128], const uint8_t *slh_pk,
                      const uint8_t *ec_pk, const uint8_t *ml_pk)
{
    uint8_t fp[64], x[1 + 128 + 1 + 255 + 64 + 128];
    size_t xl;
    if (strlen(ctx) > 255)
        return 0;
    fingerprint(fp, slh_pk, ec_pk, ml_pk);
    xl = part_input(x, 0, ctx, fp, d);
    int ok = ecdsa_ok(sig, ec_pk, x, xl);
    xl = part_input(x, 1, ctx, fp, d);
    ok &= fips_sig_ok(mldsa_sig, MLDSA, ml_pk, PNP_MLDSA_PK, sig + PNP_P384_SIG, PNP_MLDSA_SIG, ctx, x, xl);
    xl = part_input(x, 2, ctx, fp, d);
    ok &= fips_sig_ok(slh_sig, SLH, slh_pk, PNP_SLH_PK, sig + PNP_P384_SIG + PNP_MLDSA_SIG, PNP_SLH_SIG, ctx, x, xl);
    return ok;
}

void xc_csign(const uint8_t *sig, const char *ctx, const uint8_t d[128], const uint8_t *slh_pk, const uint8_t *ec_pk,
              const uint8_t *ml_pk)
{
    int ok = verify_all(sig, ctx, d, slh_pk, ec_pk, ml_pk);
#ifdef PNP_TEST
    const char *b = getenv("PNP_TEST_XCHECK_BREAK");
    ok &= !(b && !strcmp(b, "sign"));
#endif
    if (!ok)
        xc_die("a composite signature pnp made doesn't verify with OpenSSL (ECDSA P-384, ML-DSA-87 and SLH-DSA)");
}

int xc_cverify(const uint8_t *sig, const char *ctx, const uint8_t d[128], const uint8_t *slh_pk, const uint8_t *ec_pk,
               const uint8_t *ml_pk)
{
    int ok = verify_all(sig, ctx, d, slh_pk, ec_pk, ml_pk);
#ifdef PNP_TEST
    const char *b = getenv("PNP_TEST_XCHECK_BREAK");
    if (b && !strcmp(b, "verify"))
        ok = !ok;
#endif
    return ok;
}

void xc_identity(const uint8_t *seeds, const uint8_t *slh_pk, const uint8_t *ec_sk, const uint8_t *ec_pk,
                 const uint8_t *ml_seed, const uint8_t *ml_pk)
{
    static uint8_t pub[PNP_MLDSA_PK];
    size_t l;
    if (p384_pub(pub, ec_sk) < 0 || differs("identity", ec_pk, pub, PNP_P384_PK))
        xc_die("a P-384 public key");
    /* SLH-DSA from its three seeds, ML-DSA-87 from its one */
    static const struct {
        const char *alg, *param;
        size_t seedlen, pklen;
    } k[2] = {{SLH, OSSL_PKEY_PARAM_SLH_DSA_SEED, 96, PNP_SLH_PK}, {MLDSA, OSSL_PKEY_PARAM_ML_DSA_SEED, 32, PNP_MLDSA_PK}};
    for (int i = 0; i < 2; i++) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, k[i].alg, NULL);
        EVP_PKEY *s = NULL;
        OSSL_PARAM p[] = {OSSL_PARAM_construct_octet_string(k[i].param, (void *)(i ? ml_seed : seeds), k[i].seedlen),
                          OSSL_PARAM_construct_end()};
        l = 0;
        int ok = c && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_CTX_set_params(c, p) == 1 &&
                 EVP_PKEY_generate(c, &s) == 1 &&
                 EVP_PKEY_get_octet_string_param(s, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub, &l) == 1 &&
                 l == k[i].pklen && !differs("identity", i ? ml_pk : slh_pk, pub, l);
        EVP_PKEY_free(s);
        EVP_PKEY_CTX_free(c);
        if (!ok)
            xc_die(i ? "an ML-DSA-87 public key made from its seed" : "an SLH-DSA public key made from its seeds");
    }
}

void xc_keyset(int which, const uint8_t *seed, size_t seedlen, const uint8_t *pk, const uint8_t *sk)
{
    /* the largest of each: McEliece's public key, FrodoKEM's private key */
    static uint8_t opk[PNP_MCE_PK], osk[OQS_KEM_frodokem_1344_shake_length_secret_key];
    _Static_assert(sizeof osk >= OQS_KEM_classic_mceliece_8192128_length_secret_key && sizeof osk >= PNP_MLKEM_SK,
                   "osk holds every private key");
    int ok = 0;
    replay_from(seed, seedlen);
    switch (which) {
    case XC_MCE: /* public keys only: pnp's private key has its own layout */
        ok = OQS_KEM_classic_mceliece_8192128_keypair(opk, osk) == OQS_SUCCESS && !differs("keygen", pk, opk, PNP_MCE_PK);
        break;
    case XC_FRODO:
        ok = OQS_KEM_frodokem_1344_shake_keypair(opk, osk) == OQS_SUCCESS && !differs("keygen", pk, opk, PNP_FRODO_PK) &&
             !memcmp(sk, osk, PNP_FRODO_SK);
        break;
    case XC_MLKEM:
        ok = OQS_KEM_ml_kem_1024_keypair(opk, osk) == OQS_SUCCESS && !differs("keygen", pk, opk, PNP_MLKEM_PK) &&
             !memcmp(sk, osk, PNP_MLKEM_SK);
        break;
    case XC_P384:
        replay_n = replay_at = 0;
        ok = seedlen == PNP_P384_SK && p384_pub(opk, seed) == 0 && !differs("keygen", pk, opk, PNP_P384_PK);
        break;
    }
    ok &= which == XC_P384 || replay_done();
    OPENSSL_cleanse(osk, sizeof osk);
    if (!ok)
        xc_die("a key pair made from the same random bytes (%s)",
               which == XC_MCE ? "Classic McEliece" : which == XC_FRODO ? "FrodoKEM" : which == XC_MLKEM ? "ML-KEM" : "P-384");
}

void xc_sha3_256(const uint8_t h[32], const uint8_t *in, size_t n)
{
    uint8_t r[32];
    digest("SHA3-256", r, 32, in, n, NULL, 0);
    if (differs("sha3-256", h, r, 32))
        xc_die("a SHA3-256 hash of a public key");
}
#endif
