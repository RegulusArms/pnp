/* PNP Remote (the economic-warfare mode): identities, key bundles and remote packages (docs/remote.md,
 * docs/format.md). Computationally secure only, never part of the P = NP claim: for people who can't meet. This
 * file is the formats and the cryptography; rcli.c is the command line (trust store, spent keys, the warning).
 *
 * Every file here has its own magic, none of which a Native (one-time pad) path accepts. */
#ifndef PNP_REMOTE_H
#define PNP_REMOTE_H

#include "frodo.h"
#include "mceliece.h"
#include "mlkem.h"
#include "protect.h"
#include "rng.h"
#include "slhdsa.h"

#include <stddef.h>
#include <stdint.h>

#define RM_MAGIC_LEN 8
#define RM_ID_LEN 16
#define RM_FP_LEN 32
#define RM_LABEL_MAX 64

static const char RM_MAGIC_ID_PUB[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'K', '0', '0', '1'};
static const char RM_MAGIC_ID_PRIV[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'S', '0', '0', '1'};
static const char RM_MAGIC_ID_PRIV_P[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'P', '0', '0', '1'};
static const char RM_MAGIC_BUNDLE[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'B', '0', '0', '1'};
static const char RM_MAGIC_BKEY[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'S', '0', '0', '1'};
static const char RM_MAGIC_BKEY_P[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'P', '0', '0', '1'};
static const char RM_MAGIC_PKG[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'C', '0', '0', '1'};

/* identity files: magic, created (LE32 days since 1970), label length (1), label (64, zero-padded), key */
#define RM_ID_META (RM_MAGIC_LEN + 4 + 1 + RM_LABEL_MAX)
#define RM_ID_PUB_LEN (RM_ID_META + PNP_SLH_PK)
#define RM_ID_PRIV_LEN (RM_ID_META + PNP_SLH_SK)
/* protected: magic, protection block, then label/created/key (everything after the magic) under ChaCha20 */
#define RM_ID_PRIV_P_LEN (RM_ID_PRIV_LEN + PNP_PROTECT_LEN)

/* one key set: the three KEMs' public keys; and its slot: SHA3-256 of each public key (the combiner needs them,
 * and a McEliece private key doesn't hold its 1.36 MB public key), then the three private keys */
#define RM_SET_PUB (PNP_MCE_PK + PNP_FRODO_PK + PNP_MLKEM_PK)
#define RM_SLOT (3 * 32 + PNP_MCE_SK + PNP_FRODO_SK + PNP_MLKEM_SK)
#define RM_MAX_KEYS 1000

/* public bundle: magic, ID, created, expires (0: never), count, owner's public key, owner's label (1 + 64), the
 * fingerprint of the identity it is for, 3 reserved; then count key sets; then the owner's SLH-DSA signature */
#define RM_BUNDLE_HDR 200
/* private bundle: magic, ID, count, expires, the "for" fingerprint (64 bytes); then, when protected, the
 * protection block; then count state bytes (0 unused, 1 spent: its slot is zeroed); then the slots (each under its
 * own ChaCha20 stream when protected) */
#define RM_BKEY_HDR 64

/* remote package: magic, bundle ID, key index (LE32), McEliece, FrodoKEM and ML-KEM ciphertexts, the container
 * size n (LE64); then n bytes (ChaCha20 of LE64 length || file || zeros, then the 16-byte tag, padded); then the
 * sender's SLH-DSA signature */
#define RM_PKG_HDR (RM_MAGIC_LEN + RM_ID_LEN + 4 + PNP_MCE_CT + PNP_FRODO_CT + PNP_MLKEM_CT + 8)
#define RM_PKG_MIN_N ((uint64_t)1 << 20)
#define RM_PKG_MAX_N ((uint64_t)1 << 38) /* ChaCha20's 32-bit block counter: 256 GiB */

struct rm_id {
    char label[RM_LABEL_MAX + 1];
    int32_t created;
    uint8_t pk[PNP_SLH_PK];
    uint8_t sk[PNP_SLH_SK]; /* private identities only */
    int has_sk;
};

struct rm_bundle {           /* a public bundle's header */
    uint8_t id[RM_ID_LEN];
    int32_t created, expires; /* expires 0: never */
    uint32_t count;
    uint8_t owner_pk[PNP_SLH_PK];
    char owner_label[RM_LABEL_MAX + 1];
    uint8_t for_fp[RM_FP_LEN];
};

/* SHAKE256("PNP identity v1" || pk), and its printed form: 16 groups of 4 hex digits (79 characters + NUL) */
void rm_fingerprint(const uint8_t pk[PNP_SLH_PK], uint8_t fp[RM_FP_LEN]);
void rm_fp_str(const uint8_t fp[RM_FP_LEN], char out[80]);

/* A new identity (SLH-DSA key pair from pnp_rng). 0, or -1 with the reason in err. */
int rm_id_new(struct rm_id *id, const char *label, struct pnp_rng *rng, char *err, size_t errlen);
/* Writes an identity's public file, and its private file (pp non-NULL with key: protected). */
int rm_id_write_pub(const struct rm_id *id, const char *path, int force, char *err, size_t errlen);
int rm_id_write_priv(const struct rm_id *id, const char *path, const struct pnp_protect *pp, const uint8_t *key,
                     int force, char *err, size_t errlen);
/* Reads an identity file (public or private). A protected private file needs the passphrase: getpass is called
 * with the protection settings to fill a 32-byte key (0, or -1 after setting err). 0, or -1 with err. */
typedef int (*rm_unlock_fn)(const struct pnp_protect *pp, uint8_t key[32], char *err, size_t errlen);
int rm_id_read(struct rm_id *id, const char *path, rm_unlock_fn unlock, char *err, size_t errlen);

/* Makes a bundle of count key sets owned by owner (private identity) for the identity whose fingerprint is
 * for_fp, valid until expires (days, 0: never). Writes pub_path and priv_path (protected when pp is set). progress
 * is called after each key set (may be NULL). 0, or -1 with err. */
int rm_bundle_make(const char *pub_path, const char *priv_path, const struct rm_id *owner,
                   const uint8_t for_fp[RM_FP_LEN], uint32_t count, int32_t expires, const struct pnp_protect *pp,
                   const uint8_t *key, int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n),
                   char *err, size_t errlen);
/* Reads a public bundle's header and checks its owner's signature over the whole file. 0, or -1 with err. */
int rm_bundle_read(const char *path, struct rm_bundle *b, char *err, size_t errlen);

/* A private bundle's header: ID, count, expires, for_fp, protection, state bytes. */
struct rm_bkey {
    uint8_t id[RM_ID_LEN];
    uint32_t count;
    int32_t expires;
    uint8_t for_fp[RM_FP_LEN];
    int prot;
    struct pnp_protect pp;
};
int rm_bkey_read(const char *path, struct rm_bkey *k, uint8_t *states, size_t states_len, char *err, size_t errlen);

/* Encrypts in_path to out_path for key index idx of the bundle at bundle_path (already checked with
 * rm_bundle_read), signed by sender. size: the container's size n (0: automatic, the next power of two holding
 * 8 + the file + 16, at least 1 MiB). 0, or -1 with err. */
int rm_pkg_encrypt(const char *in_path, const char *out_path, const char *bundle_path, const struct rm_bundle *b,
                   uint32_t idx, const struct rm_id *sender, uint64_t size, int force, struct pnp_rng *rng,
                   char *err, size_t errlen);

/* A package's header: which bundle and key. */
struct rm_pkg {
    uint8_t bundle_id[RM_ID_LEN];
    uint32_t idx;
    uint64_t n;
};
int rm_pkg_peek(const char *path, struct rm_pkg *p, char *err, size_t errlen);

/* Decrypts the package at pkg_path with its private bundle: checks the signature with sender_pk (the identity
 * the bundle was made for), decapsulates, checks the tag, then writes out_path (or with verify, nothing). On
 * success, and unless verify, the key's slot is then destroyed in place. key: the protected bundle's key (NULL
 * when it isn't protected). 0, or -1 with err (nothing written, slot untouched). */
int rm_pkg_decrypt(const char *pkg_path, const char *bkey_path, const uint8_t sender_pk[PNP_SLH_PK],
                   const uint8_t *key, const char *out_path, int force, int verify, char *err, size_t errlen);

#endif
