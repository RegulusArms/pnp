/* The cross-check build (make xcheck -> build/pnp-xcheck; -DPNP_XCHECK): PNP Remote's cryptography is done twice,
 * once by pnp's own code and once by liboqs (FrodoKEM, ML-KEM, Classic McEliece) and OpenSSL (SHA-3, SHA-512,
 * BLAKE2b, ChaCha20, P-384's ECDH and ECDSA, ML-DSA-87, SLH-DSA), and pnp-xcheck refuses to go on when they disagree.
 * That catches a wrong answer anywhere on the path (a KEM, a combiner given the wrong input, a keystream offset, a
 * tag), not timing leaks. Three parts have no library version: the one-time MAC (mac.c), recomputed by plain
 * double-and-add (as tests/xorcheck.c does), not pnp's limb arithmetic; sntrup1277, which neither library has
 * (liboqs has only sntrup761: tests/test_pq.c compares pnp's code, which runs both, with it at 761); and HQC-256,
 * which liboqs 0.16.0 has only in the specification's 2025-08-22 version, whose keys and ciphertexts differ from
 * the 2026-10-12 one pnp follows (tests/test_pq.c checks pnp's against the HQC team's own vectors). Those two
 * secrets are taken from pnp's own code here.
 *
 * Never part of pnp or its package (pnp stays libc only): an optional build for those who want a second opinion
 * at run time, built from source with tests/xcheck/liboqs.sh and OpenSSL 3.5's libcrypto. docs/remote.md, "The
 * cross-check build". */
#ifndef PNP_XCHECK_H
#define PNP_XCHECK_H
#ifdef PNP_XCHECK

#include <stddef.h>
#include <stdint.h>

/* at start, before any sandbox: OpenSSL's algorithms and liboqs's random-bytes hook, so nothing is loaded from disk
 * later. Exits if a library is missing an algorithm. */
void xc_init(void);
/* "liboqs X, OpenSSL Y": for -v and --version */
const char *xc_versions(void);
/* a disagreement outside the layer processes: says so and stops pnp-xcheck (exit 70); part files stay hidden */
__attribute__((noreturn, format(printf, 1, 2))) void xc_die(const char *fmt, ...);

/* the random bytes a layer process drew for its encapsulations, to hand liboqs the same */
struct xc_rec {
    uint8_t b[4096]; /* McEliece's draws (a few 256-byte blocks), then the ephemeral P-384 scalar */
    size_t n;
    int over;
};
void xc_rec_init(struct xc_rec *r);
void xc_rec_add(struct xc_rec *r, const uint8_t *b, size_t n);
void xc_rec_wipe(struct xc_rec *r);

/* a layer's second opinion, kept beside pnp's in the layer's own process */
struct xc_layer {
    uint8_t ss[3][48];   /* the layer's secrets, as rlayer.c holds them: inner FrodoKEM, ML-KEM (liboqs), HQC (pnp's
                          * own); outer McEliece (liboqs), sntrup1277 (pnp's own), P-384 (OpenSSL) */
    uint8_t pkh[4][32];  /* SHA3-256 of McEliece's, FrodoKEM's, ML-KEM's and HQC's public keys (OpenSSL), when
                          * encrypting */
    uint8_t keys[2116];  /* outer: the recipient's sntrup1277 and P-384 keys */
    int have_ss, have_pkh, have_keys, keyed;
    uint8_t k[128];      /* the layer's keys, from ss by OpenSSL */
    void *cc;            /* inner: OpenSSL's ChaCha20 (EVP_CIPHER_CTX) */
    void *tag;           /* outer: OpenSSL's BLAKE2BMAC (EVP_MAC_CTX) */
    uint64_t ctr;        /* outer keystream */
    uint8_t blk[64], nonce;
    unsigned used;
    uint8_t hdr[40960];    /* the clear header, which both tags start with */
    uint8_t sealed[40960]; /* this layer's encrypted sealed header, as the container's tag covers it */
    int have_sealed;
};
void xc_layer_init(struct xc_layer *x);
void xc_layer_wipe(struct xc_layer *x); /* frees and wipes: the next package starts clean */
int xc_encaps(struct xc_layer *x, int role, const uint8_t *pks, const struct xc_rec *rec, const uint8_t *cts,
              const uint8_t *ss, char *err, size_t errlen);
int xc_decaps(struct xc_layer *x, int role, const uint8_t *sks, const uint8_t *hdr, const uint8_t *pkh,
              const uint8_t *ss, char *err, size_t errlen);
int xc_keys(struct xc_layer *x, int role, const uint8_t *hdr, const uint8_t *bind, const uint8_t *k, char *err,
            size_t errlen);
void xc_begin(struct xc_layer *x, int role);
int xc_chunk(struct xc_layer *x, int role, int op, const uint8_t *in, const uint8_t *out, size_t n, char *err,
             size_t errlen);
int xc_seal(struct xc_layer *x, int role, int op, const uint8_t *in, const uint8_t *out, char *err, size_t errlen);
int xc_final(struct xc_layer *x, int role, const uint8_t *tag, char *err, size_t errlen);

/* the main process: digests (SHA3-512 || SHA-512, mirrored by rm_dg), composite signatures, key generation */
void *xc_dg_new(void);
void xc_dg_update(void *g, const void *in, size_t n);
void xc_dg_final(void *g, const uint8_t d[128]); /* xc_die if pnp's d differs */
/* composite signatures: xc_csign's OpenSSL must verify what pnp signed; xc_cverify is OpenSSL's answer (1 good, 0
 * not). The three parts' inputs (labels, context, fingerprint) are rebuilt here from the format, not taken from pnp */
void xc_csign(const uint8_t *sig, const char *ctx, const uint8_t d[128], const uint8_t *slh_pk, const uint8_t *ec_pk,
              const uint8_t *ml_pk);
int xc_cverify(const uint8_t *sig, const char *ctx, const uint8_t d[128], const uint8_t *slh_pk, const uint8_t *ec_pk,
               const uint8_t *ml_pk);
/* an identity's three public keys from its private ones (SLH-DSA's seeds, the P-384 scalar, ML-DSA's seed) */
void xc_identity(const uint8_t *seeds, const uint8_t *slh_pk, const uint8_t *ec_sk, const uint8_t *ec_pk,
                 const uint8_t *ml_seed, const uint8_t *ml_pk);
void xc_keyset(int which, const uint8_t *seed, size_t seedlen, const uint8_t *pk, const uint8_t *sk);
void xc_sha3_256(const uint8_t h[32], const uint8_t *in, size_t n);
enum { XC_MCE, XC_FRODO, XC_MLKEM, XC_P384 };

#endif
#endif
