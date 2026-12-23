/* PNP Remote (the economic-warfare mode): identities, key bundles and remote packages (docs/remote.md,
 * docs/remote-format.md). Computationally secure only, never part of the P = NP claim: for people who can't meet. This
 * file is the formats and the cryptography; rcli.c is the command line (trust store, spent keys, the warning).
 *
 * Every file here has its own magic, none of which a Native (one-time pad) path accepts. */
#ifndef PNP_REMOTE_H
#define PNP_REMOTE_H

#include "keccak.h"
#include "frodo.h"
#include "hqc.h"
#include "mceliece.h"
#include "mldsa.h"
#include "mlkem.h"
#include "p384.h"
#include "protect.h"
#include "rng.h"
#include "sha512.h"
#include "slhdsa.h"
#include "sntrup.h"
#include "words.h"

#include <stddef.h>
#include <stdint.h>

#define RM_MAGIC_LEN 8
#define RM_ID_LEN 16
#define RM_FP_LEN RS_FP_LEN /* 64 */
#define RM_LABEL_MAX 64

/* Remote v3 (docs/remote.md): six KEMs in two layers (FrodoKEM, ML-KEM and HQC inside; Classic McEliece, sntrup1277
 * and ECDH P-384 outside), and three signatures in every composite (ECDSA P-384, ML-DSA-87, SLH-DSA: all must verify).
 * Remote v1 (retired in 0.1.1-alpha.13) and v2 (retired in 0.1.1-alpha.17) are recognised only to be refused
 * (rm_retired); their layouts are kept in docs/old/. */
static const char RM_MAGIC_ID_PUB[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'K', '0', '0', '3'};
static const char RM_MAGIC_ID_PRIV[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'S', '0', '0', '3'};
static const char RM_MAGIC_ID_PRIV_P[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'P', '0', '0', '3'};
static const char RM_MAGIC_BUNDLE[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'B', '0', '0', '3'};
static const char RM_MAGIC_BKEY[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'S', '0', '0', '3'};
static const char RM_MAGIC_BKEY_P[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'P', '0', '0', '3'};
static const char RM_MAGIC_DROP[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'D', '0', '0', '3'};
static const char RM_MAGIC_DKEY[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'K', '0', '0', '3'};
static const char RM_MAGIC_DKEY_P[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'L', '0', '0', '3'};
static const char RM_MAGIC_ENV[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'E', '0', '0', '3'}; /* every package */

/* An identity's three public keys, always stored in this order: SLH-DSA (64), ECDSA P-384 (49, compressed), ML-DSA-87
 * (2,592). Every P-384 key read is checked (rm_pub_get): a first byte of 2 or 3, x below p, a point on the curve. */
struct rm_pub {
    uint8_t slh[PNP_SLH_PK];
    uint8_t ec[PNP_P384_PK];
    uint8_t ml[PNP_MLDSA_PK];
};
#define RM_PUB_LEN (PNP_SLH_PK + PNP_P384_PK + PNP_MLDSA_PK) /* 2,705 */
void rm_pub_put(uint8_t b[RM_PUB_LEN], const struct rm_pub *k);
int rm_pub_get(struct rm_pub *k, const uint8_t b[RM_PUB_LEN]); /* 0, or -1: the P-384 key isn't a valid point */

/* identity files: magic, created (LE32 days since 1970), label length (1), label (64, zero-padded), then the keys:
 * public, the three public keys (struct rm_pub); private, the SLH-DSA private key (128), the P-384 scalar (48) and
 * the ML-DSA seed xi (32), from which the public keys are recomputed. Protected: magic, protection block, then
 * everything after the magic under ChaCha20. */
#define RM_ID_META (RM_MAGIC_LEN + 4 + 1 + RM_LABEL_MAX)
#define RM_ID_PUB_LEN (RM_ID_META + RM_PUB_LEN)                                       /* 2,782 */
#define RM_ID_PRIV_LEN (RM_ID_META + PNP_SLH_SK + PNP_P384_SK + PNP_MLDSA_SEED)     /* 285 */
#define RM_ID_PRIV_P_LEN (RM_ID_PRIV_LEN + PNP_PROTECT_LEN)                          /* 337 */

/* A composite signature: ECDSA P-384 (96) || ML-DSA-87 (4,627) || SLH-DSA-SHAKE-256s (29,792), over one message's two
 * digests D = SHA3-512(m) || SHA-512(m) (RM_DG bytes, struct rm_dg). Each part signs its own input,
 * X_i = LEN8(L_i) || L_i || LEN8(ctx) || ctx || F || d, where L_i names the profile and the part, F is the signer's
 * fingerprint, and d is D for ECDSA and ML-DSA, SHA3-512(m) for SLH-DSA; ML-DSA and SLH-DSA also take ctx as their
 * FIPS context. All three must verify (docs/remote.md, "Composite signatures"). */
#define RM_CSIG (PNP_P384_SIG + PNP_MLDSA_SIG + PNP_SLH_SIG) /* 34,515 */
#define RM_DG 128
struct rm_dg { /* the two digests of one message, computed in one pass */
    struct pnp_keccak k;
    struct pnp_sha512 s;
#ifdef PNP_XCHECK
    void *xc; /* OpenSSL's, computed alongside (xcheck.c) */
#endif
};
void rm_dg_init(struct rm_dg *g);
void rm_dg_update(struct rm_dg *g, const void *in, size_t n);
void rm_dg_final(struct rm_dg *g, uint8_t d[RM_DG]); /* wipes the state */
void rm_dg(uint8_t d[RM_DG], const void *in, size_t n);

/* One key set: the KEMs' public keys, and its slot: SHA3-256 of the McEliece, FrodoKEM, ML-KEM and HQC public keys
 * (the combiners need them, and a McEliece private key doesn't hold its 1.36 MB public key, nor HQC's 32-byte seed
 * its 7 KB one; sntrup1277's private key holds its own public key, and P-384's is recomputed), then the private
 * keys. Offsets within each: */
#define RM_SET_MCE 0
#define RM_SET_FR (RM_SET_MCE + PNP_MCE_PK)
#define RM_SET_ML (RM_SET_FR + PNP_FRODO_PK)
#define RM_SET_HQ (RM_SET_ML + PNP_MLKEM_PK)
#define RM_SET_NT (RM_SET_HQ + PNP_HQC_PK)
#define RM_SET_P (RM_SET_NT + PNP_SNTRUP1277_PK)
#define RM_SET_PUB (RM_SET_P + PNP_P384_PK)
#define RM_PKH 128 /* SHA3-256 of McEliece's, FrodoKEM's, ML-KEM's and HQC's public keys */
#define RM_SLOT_MCE RM_PKH
#define RM_SLOT_FR (RM_SLOT_MCE + PNP_MCE_SK)
#define RM_SLOT_ML (RM_SLOT_FR + PNP_FRODO_SK)
#define RM_SLOT_HQ (RM_SLOT_ML + PNP_MLKEM_SK)
#define RM_SLOT_NT (RM_SLOT_HQ + PNP_HQC_SK)
#define RM_SLOT_P (RM_SLOT_NT + PNP_SNTRUP1277_SK)
#define RM_SLOT (RM_SLOT_P + PNP_P384_SK)
/* each layer's private keys as its worker gets them: inner FrodoKEM || ML-KEM || HQC (a slot's own order), outer
 * McEliece || sntrup1277 || P-384 (gathered from the slot) */
#define RM_ISK (PNP_FRODO_SK + PNP_MLKEM_SK + PNP_HQC_SK)
#define RM_OSK (PNP_MCE_SK + PNP_SNTRUP1277_SK + PNP_P384_SK)
#define RM_MAX_KEYS 1000

/* private bundle: magic, ID, count, expires, the "for" fingerprint (64), zeros to 96 bytes; then, when protected,
 * the protection block; then count state bytes (0 unused, 1 spent: its slot is zeroed); then the slots (each under
 * its own ChaCha20 stream when protected) */
#define RM_BKEY_HDR 96

/* Drop bundles. Key i is for senders from day start + i*days to start + (i+1)*days - 1, and any number of them may
 * use it (the KEMs are IND-CCA2, so reusing an encapsulation key keeps secrecy; what reuse gives up is forward
 * secrecy for the key's lifetime). Its private half is destroyed grace days after its window ends. The private drop
 * bundle: magic, ID, count, start, days, grace, zeros to 96 bytes (RM_BKEY_HDR); then as a private bundle
 * (protection block when locked, state bytes: 0 live, 1 destroyed; slots). */
#define RM_DROP_DAYS_MAX 366
#define RM_GRACE_MAX 365

/* a package's container: n bytes, from 1 MiB up to ChaCha20's 32-bit block counter (256 GiB; the inner layer's) */
#define RM_PKG_MIN_N ((uint64_t)1 << 20)
#define RM_PKG_MAX_N ((uint64_t)1 << 38)

/* public bundles (paired and drop): a 2,880-byte header (remote.c has the offsets), N key sets, the owner's composite
 * signature */
#define RM_BUNDLE_HDR 2880

/* A package (PNPRE003), paired or drop alike, in two layers (rlayer.c; docs/remote-format.md "Packages"): the clear
 * header (magic, bundle ID, key number, the KEMs' ciphertexts (ECDH's: the ephemeral public key), n), then the
 * sealed signature header (inner layer, then outer, each its stream's nonce 1), then its two tags (inner, outer),
 * then the container (n - 32 bytes: inner layer, then outer), then its two tags (inner, outer). The sealed header
 * holds the kind (1 one file, 2 several), the sender's public keys and label, and the sender's composite signature
 * (context "PNP Remote package v3") of the digests D (rm_dg) of clear header || sealed header bytes 0 to RM_SENDER - 1
 * || the container as it is in the file. Each layer's sealed-header tag covers its own encryption of the sealed header
 * and is checked before anything in it is read; each layer's container tag covers clear header || its encryption
 * of the container || its encryption of the sealed header. The contents (after the container's 8-byte length): R
 * (8), a reply bundle of R bytes, then the file, or the list of files and the files. */
#define RM_H_MCE 28 /* the clear header's ciphertexts, after magic, bundle ID and key number */
#define RM_H_FR (RM_H_MCE + PNP_MCE_CT)
#define RM_H_ML (RM_H_FR + PNP_FRODO_CT)
#define RM_H_HQ (RM_H_ML + PNP_MLKEM_CT)
#define RM_H_NT (RM_H_HQ + PNP_HQC_CT)
#define RM_H_EPK (RM_H_NT + PNP_SNTRUP1277_CT)
#define RM_PKG_HDR (RM_H_EPK + PNP_P384_PK + 8) /* the last 8: n */
#define RM_SENDER (1 + RM_PUB_LEN + 1 + RM_LABEL_MAX) /* kind and sender: what D covers */
#define RM_SEALED (RM_SENDER + RM_CSIG)
#define RM_STAG 32  /* the sealed header's two tags */
#define RM_CTAGS 32 /* the container's two tags, at its end */
#define RM_ROOM (8 + RM_CTAGS) /* a container of n bytes holds n - 40 bytes of contents */
#define RM_BODY (RM_PKG_HDR + RM_SEALED + RM_STAG) /* where the container starts */
#define RM_KIND_FILE 1
#define RM_KIND_FILES 2
#define RM_REPLY_MAX (RM_BUNDLE_HDR + (uint64_t)RM_MAX_KEYS * RM_SET_PUB + RM_CSIG)

struct rm_id {
    char label[RM_LABEL_MAX + 1];
    int32_t created;
    struct rm_pub pub;
    uint8_t slh_sk[PNP_SLH_SK]; /* private identities only: */
    uint8_t ec_sk[PNP_P384_SK];
    uint8_t ml_seed[PNP_MLDSA_SEED];
    int has_sk;
};

struct rm_bundle {           /* a public bundle's header (a paired bundle, or a drop bundle) */
    uint8_t id[RM_ID_LEN];
    int32_t created, expires; /* expires 0: never; a drop bundle: the last key's last day */
    uint32_t count;
    struct rm_pub owner;
    char owner_label[RM_LABEL_MAX + 1];
    uint8_t for_fp[RM_FP_LEN]; /* zeros in a drop bundle */
    int drop;
    int32_t start;          /* drop bundles: key 0's first day, */
    uint32_t days, grace;   /* each key's days, and the days its private half is kept after them */
};

/* A retired Remote file (v1 or v2), by its first n bytes (its magic): a short name for it ("a Remote v2
 * identity"...), with *note set to the sentence that follows (which pnp retired it, where its formats are kept,
 * which pnp still reads it); or NULL if it isn't one. Readers call it to say why such a file is refused. */
const char *rm_retired(const void *b, size_t n, const char **note);
#define RM_RETIRED_V1                                                                                                 \
    "Remote v1 was retired in pnp 0.1.1-alpha.13 (its formats are kept in docs/old/remote-v1-format.md); pnp "        \
    "0.1.1-alpha.12 and earlier read it"
#define RM_RETIRED_V2                                                                                                 \
    "Remote v2 was retired in pnp 0.1.1-alpha.17 (its formats are kept in docs/old/remote-v2-format.md); pnp "        \
    "0.1.1-alpha.16 reads it"

/* Remote v3 as pnp 0.1.1-alpha.17 wrote it, before HQC-256 joined the inner layer: 0.1.2-alpha.0 changed the layout
 * in place, magics unchanged, so only the sizes tell such a file apart (a key set of 1,383,028 bytes, a slot of
 * 67,163, a package of n + 62,722 with n at 25,396). Readers name it with RM_PRE_HQC_NOTE instead of calling it
 * damaged. Identities and signatures hold no KEM key and didn't change. */
#define RM_PRE_HQC_SET 1383028
#define RM_PRE_HQC_SLOT 67163
#define RM_PRE_HQC_BODY 62722
#define RM_PRE_HQC_N_AT 25396
#define RM_PRE_HQC_NOTE                                                                                              \
    "Remote v3 took HQC-256 into its inner layer in pnp 0.1.2-alpha.0, which changed the layout in place; pnp "      \
    "0.1.1-alpha.17 reads it"

/* A fingerprint, 64 bytes: SHAKE256(I, 32 bytes) || the first 32 bytes of SHA-512(I), where I = "PNP identity v3"
 * || the three public keys (struct rm_pub, in its order). Two hash families side by side, so that finding a second
 * identity with someone's fingerprint (or two with one) means breaking both (docs/remote.md). Its printed form: 32
 * groups of 4 hex digits (159 characters + NUL). */
#define RM_FP_STR 160
void rm_fingerprint(const struct rm_pub *k, uint8_t fp[RM_FP_LEN]);
void rm_fp_str(const uint8_t fp[RM_FP_LEN], char out[RM_FP_STR]);
/* an identity's own fingerprint */
void rm_id_fp(const struct rm_id *id, uint8_t fp[RM_FP_LEN]);

/* 1 if s is UTF-8 text without control characters (C0, DEL, C1), as a new identity's name must be. Names read from
 * files aren't held to it (older pnp didn't check), so every name shown is cleaned anyway (rm_shown). */
int rm_name_printable(const char *s);
/* a name as pnp shows it: a copy with control characters (C0, DEL, C1) as "?" (pnp_clean); returns out */
#define RM_SHOWN (RM_LABEL_MAX + 1)
const char *rm_shown(const char *label, char out[RM_SHOWN]);
/* A new identity (three independent key pairs, SLH-DSA, ECDSA P-384 and ML-DSA-87, each from its own bytes of
 * pnp_rng), named label (1-64 bytes, rm_name_printable). 0, or -1 with the reason in err. */
int rm_id_new(struct rm_id *id, const char *label, struct pnp_rng *rng, char *err, size_t errlen);
/* Writes an identity's public file, and its private file (pp non-NULL with key: protected). */
int rm_id_write_pub(const struct rm_id *id, const char *path, int force, char *err, size_t errlen);
int rm_id_write_priv(const struct rm_id *id, const char *path, const struct pnp_protect *pp, const uint8_t *key,
                     int force, char *err, size_t errlen);
/* Reads an identity file (public or private). A protected private file needs the passphrase: getpass is called
 * with the protection settings to fill a 32-byte key (0, or -1 after setting err). 0, or -1 with err. */
typedef int (*rm_unlock_fn)(const struct pnp_protect *pp, uint8_t key[32], char *err, size_t errlen);
int rm_id_read(struct rm_id *id, const char *path, rm_unlock_fn unlock, char *err, size_t errlen);
/* A public identity's bytes (as its .pnp-id.pub file holds them), and reading them back (what: a name for messages;
 * PNP Remote's text form, rsign.c, carries them). 0, or -1 with err. */
void rm_id_pub_bytes(const struct rm_id *id, uint8_t buf[RM_ID_PUB_LEN]);
int rm_id_parse_pub(const uint8_t *buf, size_t n, struct rm_id *id, const char *what, char *err, size_t errlen);

/* Composite signatures: signs d with ctx as id (a private identity; each part hedged with its own fresh bytes from
 * rng), and checks one against the signer's three public keys (1 if all three parts verify, else 0). */
int rm_csign(uint8_t sig[RM_CSIG], const char *ctx, const uint8_t d[RM_DG], const struct rm_id *id,
             struct pnp_rng *rng, char *err, size_t errlen);
int rm_cverify(const uint8_t sig[RM_CSIG], const char *ctx, const uint8_t d[RM_DG], const struct rm_pub *k);

/* Makes a bundle of count key sets owned by owner (private identity) for the identity whose fingerprint is
 * for_fp, valid until expires (days, 0: never). Writes pub_path and priv_path (protected when pp is set). progress
 * is called after each key set (may be NULL). 0, or -1 with err. */
int rm_bundle_make(const char *pub_path, const char *priv_path, const struct rm_id *owner,
                   const uint8_t for_fp[RM_FP_LEN], uint32_t count, int32_t expires, const struct pnp_protect *pp,
                   const uint8_t *key, int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n),
                   char *err, size_t errlen);
/* Makes a drop bundle of count keys owned by owner: key i for days start + i*days .. start + (i+1)*days - 1, its
 * private half kept grace days after that. Otherwise as rm_bundle_make. */
int rm_drop_make(const char *pub_path, const char *priv_path, const struct rm_id *owner, uint32_t count,
                 int32_t start, uint32_t days, uint32_t grace, const struct pnp_protect *pp, const uint8_t *key,
                 int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n), char *err,
                 size_t errlen);
/* Reads a public bundle's header (paired or drop) and checks its owner's signature over the whole file. 0, or -1
 * with err. */
int rm_bundle_read(const char *path, struct rm_bundle *b, char *err, size_t errlen);
/* A drop key's window: its first and last day */
void rm_drop_window(int32_t start, uint32_t days, uint32_t idx, int32_t *first, int32_t *last);

/* A private bundle's header: ID, count, expires, for_fp, protection, state bytes. */
struct rm_bkey {
    uint8_t id[RM_ID_LEN];
    uint32_t count;
    int32_t expires;
    uint8_t for_fp[RM_FP_LEN];
    int prot;
    struct pnp_protect pp;
    int drop; /* a private drop bundle: */
    int32_t start;
    uint32_t days, grace;
};
int rm_bkey_read(const char *path, struct rm_bkey *k, uint8_t *states, size_t states_len, char *err, size_t errlen);
/* Destroys key idx of a private bundle in place, holding the bundle's lock (remote.c bkey_lock): its slot
 * overwritten with zeros, then its state byte set, each fsynced. 0; -1 with err when the slot couldn't be zeroed
 * (the key is still there); -2 with err when it was zeroed but its state byte couldn't be set (the key is gone; a
 * later decrypt sees the zeros and says so). */
int rm_bkey_destroy(const char *path, const struct rm_bkey *k, uint32_t idx, char *err, size_t errlen);
/* A private drop bundle's keys whose time is over (today past window + grace) and not yet destroyed: destroys
 * them. The number destroyed, or -1 with err. */
int rm_drop_sweep(const char *path, int32_t today, char *err, size_t errlen);

/* A package's list of files (when it holds several), inside the container: count (LE32, 2 to RM_FILES_MAX), then for each file
 * its name's length (1 byte), the name, its size (LE64). Names are 1-255 bytes without "/" or NUL, never "." or
 * "..", all different. */
#define RM_FILES_MAX 1000
#define RM_LIST_MAX (4 + RM_FILES_MAX * (1 + 255 + 8))
struct rm_list {
    uint32_t count;
    char (*names)[256]; /* malloc'd, count entries */
    uint64_t *sizes;    /* malloc'd */
    size_t len;         /* the list's length in bytes */
};
/* Reads a list from the first have bytes of b: 1 when whole (l filled; free with rm_list_free), 0 if more bytes are
 * needed, -1 if damaged (err set). */
int rm_list_parse(const uint8_t *b, size_t have, struct rm_list *l, char *err, size_t errlen);
void rm_list_free(struct rm_list *l);
/* 1 if name is acceptable as a file name in a package (see above) */
int rm_name_ok(const char *name, size_t len);

/* A package's clear header: which bundle and key, and the container's size (one file or several, paired or drop, is
 * known only once it's opened) */
struct rm_pkg {
    uint8_t bundle_id[RM_ID_LEN];
    uint32_t idx;
    uint64_t n;
};
int rm_pkg_peek(const char *path, struct rm_pkg *p, char *err, size_t errlen);

/* ---- packages (PNPRE003) */

/* The container size n that rm_env_encrypt would give a package of the nin files in_paths (and a reply bundle of
 * reply_keys keys, 0 for none), sized as size says (0: automatic): what it checks before writing, for the caller to
 * check first, before a key is taken. 0 with err when the files can't be opened or don't fit. */
uint64_t rm_env_size(const char *const *in_paths, int nin, uint32_t reply_keys, uint64_t size, char *err,
                     size_t errlen);

/* Encrypts the nin files in_paths to out_path for key index idx of the bundle at bundle_path (already checked with
 * rm_bundle_read; paired or drop), signed by sender (a private identity), carrying the public bundle at reply_path
 * inside when it isn't NULL. Several files go in with their names (each file's last path component). size: the
 * container's size n (0: automatic, the next power of two holding 8 + the contents + 16, at least 1 MiB). 0, or -1
 * with err. */
int rm_env_encrypt(const char *const *in_paths, int nin, const char *out_path, const char *bundle_path,
                   const struct rm_bundle *b, uint32_t idx, const struct rm_id *sender, const char *reply_path,
                   uint64_t size, int force, struct pnp_rng *rng, char *err, size_t errlen);

/* What decrypting a package needs and finds. Paired (a private bundle made for one identity): the sender in the
 * sealed header must have that identity's fingerprint, or the package is refused before its container is read;
 * drop: whoever signed it is reported. Then pass 1 checks the tag and the signature over the encrypted container
 * (nothing decrypted), pass 2 decrypts into part files, and the outputs are put in place only if pass 2 read the
 * same bytes. A paired key's slot is then destroyed; a drop key stays (and one whose time is over is destroyed
 * instead, the package refused). */
struct rm_env_info {
    const char *sender_path, *reply_path; /* in (drop: the sender's public identity; either: the reply bundle) */
    struct rm_id sender;                  /* out: who signed it */
    int has_reply, drop, multi;           /* out */
    int32_t first, last;                  /* out: a drop key's window */
    void (*waiting)(const char *bkey_path); /* in, optional: called once if another pnp holds the bundle's lock */
    /* out, when decrypted with a paired key: 0 the key destroyed; 1 it could NOT be destroyed and is still in the
     * private bundle (single use no longer holds for it: a security warning); 2 its slot was zeroed but its state
     * byte couldn't be set (the key is gone) */
    int key_kept;
};
int rm_env_decrypt(const char *pkg_path, const char *bkey_path, const uint8_t *key, const char *out_path, int force,
                   int verify, char **files, struct rm_env_info *ei, char *err, size_t errlen);

#endif
