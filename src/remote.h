/* PNP Remote (the economic-warfare mode): identities, key bundles and remote packages (docs/remote.md,
 * docs/remote-format.md). Computationally secure only, never part of the P = NP claim: for people who can't meet. This
 * file is the formats and the cryptography; rcli.c is the command line (trust store, spent keys, the warning).
 *
 * Every file here has its own magic, none of which a Native (one-time pad) path accepts. */
#ifndef PNP_REMOTE_H
#define PNP_REMOTE_H

#include "c25519.h"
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
static const char RM_MAGIC_PKG2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'C', '0', '0', '2'}; /* several files */
/* drop bundles (anyone may send with them, docs/remote.md "Drop bundles"): public, private, private locked; and
 * the anonymous packages sent with them, one file or several */
static const char RM_MAGIC_DROP[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'D', '0', '0', '1'};
static const char RM_MAGIC_DKEY[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'K', '0', '0', '1'};
static const char RM_MAGIC_DKEY_P[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'L', '0', '0', '1'};
static const char RM_MAGIC_DPKG[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'A', '0', '0', '1'};
static const char RM_MAGIC_DPKG2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'A', '0', '0', '2'};

/* Remote v2 (docs/remote.md "Remote v2"): X25519 as a fourth KEM, Ed25519 beside SLH-DSA in every signature
 * (both must verify), and one package layout for paired and drop packages with the sender sealed inside. Its own
 * magics: v1 files stay readable, and a v1 reader refuses v2 files. */
static const char RM_MAGIC_ID_PUB2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'K', '0', '0', '2'};
static const char RM_MAGIC_ID_PRIV2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'S', '0', '0', '2'};
static const char RM_MAGIC_ID_PRIV_P2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'P', '0', '0', '2'};
static const char RM_MAGIC_UPGRADE[RM_MAGIC_LEN] = {'P', 'N', 'P', 'I', 'U', '0', '0', '2'};
static const char RM_MAGIC_BUNDLE2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'B', '0', '0', '2'};
static const char RM_MAGIC_BKEY2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'S', '0', '0', '2'};
static const char RM_MAGIC_BKEY_P2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'P', '0', '0', '2'};
static const char RM_MAGIC_DROP2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'D', '0', '0', '2'};
static const char RM_MAGIC_DKEY2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'K', '0', '0', '2'};
static const char RM_MAGIC_DKEY_P2[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'L', '0', '0', '2'};
static const char RM_MAGIC_ENV[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'E', '0', '0', '2'}; /* every v2 package */

/* identity files: magic, created (LE32 days since 1970), label length (1), label (64, zero-padded), key */
#define RM_ID_META (RM_MAGIC_LEN + 4 + 1 + RM_LABEL_MAX)
#define RM_ID_PUB_LEN (RM_ID_META + PNP_SLH_PK)
#define RM_ID_PRIV_LEN (RM_ID_META + PNP_SLH_SK)
/* protected: magic, protection block, then label/created/key (everything after the magic) under ChaCha20 */
#define RM_ID_PRIV_P_LEN (RM_ID_PRIV_LEN + PNP_PROTECT_LEN)
/* v2: the same, with the Ed25519 public key (32) after the SLH-DSA one, or the Ed25519 seed (32) after the SLH-DSA
 * private key */
#define RM_ID_PUB2_LEN (RM_ID_META + PNP_SLH_PK + PNP_ED_PK)
#define RM_ID_PRIV2_LEN (RM_ID_META + PNP_SLH_SK + PNP_ED_SEED)
#define RM_ID_PRIV2_P_LEN (RM_ID_PRIV2_LEN + PNP_PROTECT_LEN)

/* A v2 composite signature: Ed25519 (64) || SLH-DSA-SHAKE-256s (29,792), both over the same 64-byte digest d with
 * the same context ctx (Ed25519 signs "PNP composite v2" || LEN8(ctx) || ctx || d, SLH-DSA signs d with context
 * ctx). Both must verify. */
#define RM_CSIG (PNP_ED_SIG + PNP_SLH_SIG)

/* the upgrade statement (NAME.pnp-id-upgrade): magic, the v1 public identity, the v2 public identity, then the
 * composite signature (context "PNP identity upgrade v2") of SHA3-512 of those bytes, its SLH-DSA half made by the
 * key both identities share */
#define RM_UPGRADE_LEN (RM_MAGIC_LEN + RM_ID_PUB_LEN + RM_ID_PUB2_LEN + RM_CSIG)

/* one key set: the three KEMs' public keys; and its slot: SHA3-256 of each public key (the combiner needs them,
 * and a McEliece private key doesn't hold its 1.36 MB public key), then the three private keys */
#define RM_SET_PUB (PNP_MCE_PK + PNP_FRODO_PK + PNP_MLKEM_PK)
#define RM_SLOT (3 * 32 + PNP_MCE_SK + PNP_FRODO_SK + PNP_MLKEM_SK)
#define RM_MAX_KEYS 1000
/* v2: X25519's public key (32) last in a key set, its private key (32) last in a slot (its public key is recomputed
 * from it, one scalar multiplication) */
#define RM_SET_PUB2 (RM_SET_PUB + PNP_X25519_LEN)
#define RM_SLOT2 (RM_SLOT + PNP_X25519_LEN)

/* public bundle: magic, ID, created, expires (0: never), count, owner's public key, owner's label (1 + 64), the
 * fingerprint of the identity it is for, 3 reserved; then count key sets; then the owner's SLH-DSA signature */
#define RM_BUNDLE_HDR 200
/* private bundle: magic, ID, count, expires, the "for" fingerprint (64 bytes); then, when protected, the
 * protection block; then count state bytes (0 unused, 1 spent: its slot is zeroed); then the slots (each under its
 * own ChaCha20 stream when protected) */
#define RM_BKEY_HDR 64

/* Drop bundles. Key i is for senders from day start + i*days to start + (i+1)*days - 1, and any number of them may
 * use it (the three KEMs are IND-CCA2, so reusing an encapsulation key keeps secrecy; what reuse gives up is
 * forward secrecy for the key's lifetime). Its private half is destroyed grace days after its window ends.
 * Public drop bundle: magic, ID, created, start, days, count, owner's public key, owner's label (1 + 64), grace,
 * zeros to 200 bytes; then count key sets; then the owner's SLH-DSA signature (context "PNP Remote drop bundle
 * v1"). Private drop bundle: magic, ID, count, start, days, grace, zeros to 64 bytes; then as a private bundle
 * (protection block when locked, state bytes: 0 live, 1 destroyed; slots). */
#define RM_DROP_DAYS_MAX 366
#define RM_GRACE_MAX 365

/* A drop package is laid out as a remote package (same header), but nothing in it names the sender: the contents
 * start with the sender block, the sender's public identity and the length of an optional reply bundle (a bundle
 * the sender made for the drop's owner), then that bundle, then the file or list and files. After the container's
 * n - 16 bytes come the sender's signature, encrypted (the ChaCha20 stream continues over it), then the tag over
 * header || everything encrypted. The signature covers SHA3-512(header || the decrypted container), context "PNP
 * Remote drop package v1". So the container holds at most RM_DPKG_MAX_N bytes (the signature's 29792 must fit
 * under ChaCha20's 2^32 blocks too). */
#define RM_SENDER_LEN (PNP_SLH_PK + 1 + RM_LABEL_MAX + 8)
#define RM_DPKG_MAX_N ((uint64_t)1 << 37)
#define RM_REPLY_MAX (200 + (uint64_t)RM_MAX_KEYS * RM_SET_PUB + PNP_SLH_SIG)

/* remote package: magic, bundle ID, key index (LE32), McEliece, FrodoKEM and ML-KEM ciphertexts, the container
 * size n (LE64); then n bytes (ChaCha20 of LE64 length || contents || zeros, then the 16-byte tag); then the
 * sender's SLH-DSA signature. The contents: the file (PNPRC001), or the list of files then the files (PNPRC002). */
#define RM_PKG_HDR (RM_MAGIC_LEN + RM_ID_LEN + 4 + PNP_MCE_CT + PNP_FRODO_CT + PNP_MLKEM_CT + 8)
#define RM_PKG_MIN_N ((uint64_t)1 << 20)
#define RM_PKG_MAX_N ((uint64_t)1 << 38) /* ChaCha20's 32-bit block counter: 256 GiB */

/* v2 bundles: a 256-byte header (both public kinds; remote.c has the offsets), N key sets, the owner's composite
 * signature. The private halves keep v1's 64-byte header, with v2 slots. */
#define RM_BUNDLE_HDR2 256

/* A v2 package (PNPRE002), paired or drop alike: the clear header (magic, bundle ID, key number, the four KEMs'
 * ciphertexts (X25519's: the ephemeral public key), n), then the sealed signature header (ChaCha20 nonce 1), then the
 * container (n - 16 bytes, ChaCha20 nonce 0), then the tag. The sealed header holds the kind (1 one file, 2
 * several), the sender's public keys and label, and the sender's composite signature (context "PNP Remote package
 * v2") of d = SHA3-512(clear header || sealed header bytes 0-161 || the encrypted container). The tag is the MAC of
 * clear header || encrypted container || encrypted sealed header. The contents (after the container's 8-byte
 * length): R (8), a reply bundle of R bytes, then the file, or the list of files and the files. */
#define RM2_PKG_HDR (RM_MAGIC_LEN + RM_ID_LEN + 4 + PNP_MCE_CT + PNP_FRODO_CT + PNP_MLKEM_CT + PNP_X25519_LEN + 8)
#define RM2_SENDER (1 + PNP_SLH_PK + PNP_ED_PK + 1 + RM_LABEL_MAX) /* kind and sender: what d covers */
#define RM2_SEALED (RM2_SENDER + RM_CSIG)
#define RM2_KIND_FILE 1
#define RM2_KIND_FILES 2
#define RM2_REPLY_MAX (RM_BUNDLE_HDR2 + (uint64_t)RM_MAX_KEYS * RM_SET_PUB2 + RM_CSIG)

struct rm_id {
    char label[RM_LABEL_MAX + 1];
    int32_t created;
    int ver;                /* 1, or 2 (with an Ed25519 key) */
    uint8_t pk[PNP_SLH_PK];
    uint8_t sk[PNP_SLH_SK]; /* private identities only */
    uint8_t ed_pk[PNP_ED_PK];
    uint8_t ed_sk[PNP_ED_SEED]; /* v2 private identities only */
    int has_sk;
};

struct rm_bundle {           /* a public bundle's header (a paired bundle, or a drop bundle) */
    uint8_t id[RM_ID_LEN];
    int32_t created, expires; /* expires 0: never; a drop bundle: the last key's last day */
    uint32_t count;
    uint8_t owner_pk[PNP_SLH_PK];
    uint8_t owner_ed[PNP_ED_PK]; /* v2 */
    char owner_label[RM_LABEL_MAX + 1];
    uint8_t for_fp[RM_FP_LEN]; /* zeros in a drop bundle */
    int ver;
    int drop;
    int32_t start;          /* drop bundles: key 0's first day, */
    uint32_t days, grace;   /* each key's days, and the days its private half is kept after them */
};

/* SHAKE256("PNP identity v1" || pk), and its printed form: 16 groups of 4 hex digits (79 characters + NUL) */
void rm_fingerprint(const uint8_t pk[PNP_SLH_PK], uint8_t fp[RM_FP_LEN]);
void rm_fp_str(const uint8_t fp[RM_FP_LEN], char out[80]);
/* v2: SHAKE256("PNP identity v2" || SLH-DSA public key || Ed25519 public key) */
void rm_fingerprint2(const uint8_t pk[PNP_SLH_PK], const uint8_t ed_pk[PNP_ED_PK], uint8_t fp[RM_FP_LEN]);
/* an identity's own fingerprint, by its version */
void rm_id_fp(const struct rm_id *id, uint8_t fp[RM_FP_LEN]);

/* A new identity (SLH-DSA key pair from pnp_rng; ver 2: and an Ed25519 key, independent of it). 0, or -1 with the
 * reason in err. */
int rm_id_new(struct rm_id *id, const char *label, int ver, struct pnp_rng *rng, char *err, size_t errlen);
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
void rm_id_pub_bytes(const struct rm_id *id, uint8_t buf[RM_ID_PUB2_LEN]);
int rm_id_parse_pub(const uint8_t *buf, size_t n, struct rm_id *id, const char *what, char *err, size_t errlen);
/* the length of an identity's public bytes, by version */
size_t rm_id_pub_len(const struct rm_id *id);

/* Composite signatures (v2): signs d with ctx as id (a v2 private identity; SLH-DSA hedged with bytes from rng),
 * and checks one against the two public keys (1 if both halves verify, else 0). */
int rm_csign(uint8_t sig[RM_CSIG], const char *ctx, const uint8_t d[64], const struct rm_id *id,
             struct pnp_rng *rng, char *err, size_t errlen);
int rm_cverify(const uint8_t sig[RM_CSIG], const char *ctx, const uint8_t d[64], const uint8_t pk[PNP_SLH_PK],
               const uint8_t ed_pk[PNP_ED_PK]);

/* The upgrade statement: from a v1 private identity and the v2 one that keeps its SLH-DSA key (out:
 * RM_UPGRADE_LEN bytes); and reading one back (v1 and v2 public identities out, both signatures checked). 0, or -1
 * with err. */
int rm_upgrade_make(uint8_t *out, const struct rm_id *v1, const struct rm_id *v2, struct pnp_rng *rng, char *err,
                    size_t errlen);
int rm_upgrade_read(const uint8_t *b, size_t n, struct rm_id *v1, struct rm_id *v2, char *err, size_t errlen);

/* Makes a bundle of count key sets owned by owner (private identity) for the identity whose fingerprint is
 * for_fp, valid until expires (days, 0: never). Writes pub_path and priv_path (protected when pp is set). progress
 * is called after each key set (may be NULL). ver: the format, 1 or 2 (2 needs a v2 owner; for_fp is then a v2
 * fingerprint). 0, or -1 with err. */
int rm_bundle_make(int ver, const char *pub_path, const char *priv_path, const struct rm_id *owner,
                   const uint8_t for_fp[RM_FP_LEN], uint32_t count, int32_t expires, const struct pnp_protect *pp,
                   const uint8_t *key, int force, struct pnp_rng *rng, void (*progress)(uint32_t done, uint32_t n),
                   char *err, size_t errlen);
/* Makes a drop bundle of count keys owned by owner: key i for days start + i*days .. start + (i+1)*days - 1, its
 * private half kept grace days after that. Otherwise as rm_bundle_make. */
int rm_drop_make(int ver, const char *pub_path, const char *priv_path, const struct rm_id *owner, uint32_t count,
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
    int ver;
};
int rm_bkey_read(const char *path, struct rm_bkey *k, uint8_t *states, size_t states_len, char *err, size_t errlen);
/* Destroys key idx of a private bundle in place: its slot overwritten with zeros, then its state byte set, each
 * fsynced. 0, or -1 with err. */
int rm_bkey_destroy(const char *path, const struct rm_bkey *k, uint32_t idx, char *err, size_t errlen);
/* A private drop bundle's keys whose time is over (today past window + grace) and not yet destroyed: destroys
 * them. The number destroyed, or -1 with err. */
int rm_drop_sweep(const char *path, int32_t today, char *err, size_t errlen);

/* Encrypts the nin files in_paths to out_path for key index idx of the bundle at bundle_path (already checked with
 * rm_bundle_read), signed by sender. One file makes a PNPRC001 package (the file alone); several make a PNPRC002
 * package, which holds their names (each file's last path component) and contents. size: the container's size n
 * (0: automatic, the next power of two holding 8 + the contents + 16, at least 1 MiB). A drop bundle makes a drop
 * package (PNPRA001/2: the sender inside, see above), carrying the public bundle at reply_path when it isn't NULL.
 * 0, or -1 with err. */
int rm_pkg_encrypt(const char *const *in_paths, int nin, const char *out_path, const char *bundle_path,
                   const struct rm_bundle *b, uint32_t idx, const struct rm_id *sender, const char *reply_path,
                   uint64_t size, int force, struct pnp_rng *rng, char *err, size_t errlen);

/* A drop package's sender block: the sender's public identity (in id) and the reply bundle's length. 0, or -1 with
 * err. */
int rm_sender_parse(const uint8_t b[RM_SENDER_LEN], struct rm_id *id, uint64_t *reply_len, char *err,
                    size_t errlen);

/* A PNPRC002 package's list of files, inside the container: count (LE32, 2 to RM_FILES_MAX), then for each file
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

/* A package's header: which bundle and key; multi: several files; drop: a drop package (PNPRA00x); ver 2: a
 * PNPRE002 package (multi and drop then only known once it's opened: both 0 here). */
struct rm_pkg {
    uint8_t bundle_id[RM_ID_LEN];
    uint32_t idx;
    uint64_t n;
    int multi, drop, ver;
};
int rm_pkg_peek(const char *path, struct rm_pkg *p, char *err, size_t errlen);

/* Decrypts the package at pkg_path with its private bundle: checks the signature with sender_pk (the identity
 * the bundle was made for), decapsulates, checks the tag, then writes out_path (or with verify, nothing). For a
 * PNPRC002 package out_path is a new folder holding the files, built under a hidden name beside it and renamed into
 * place only after every check passes; an existing folder is refused, or with force moved aside to
 * out_path.old-N (never deleted). files: the package's file names (several files only; malloc'd, one per line,
 * or NULL). On success, and unless verify, the key's slot is then destroyed in place. key: the protected bundle's
 * key (NULL when it isn't protected). 0 (err may hold a warning), or -1 with err (nothing written, slot
 * untouched). */
struct rm_drop_info;
int rm_pkg_decrypt(const char *pkg_path, const char *bkey_path, const uint8_t sender_pk[PNP_SLH_PK],
                   const uint8_t *key, const char *out_path, int force, int verify, char **files,
                   struct rm_drop_info *di, char *err, size_t errlen);

/* For a drop package (sender_pk NULL): where its side files go, and what was found. The sender's public identity is
 * written to sender_path, and a reply bundle, when the package holds one, to reply_path (neither with verify). A
 * drop key is never destroyed by decrypting (others may send with it); one whose time is over (window + grace) is
 * destroyed instead, and the package refused. */
struct rm_drop_info {
    const char *sender_path, *reply_path; /* in */
    struct rm_id sender;                  /* out: who signed it (the public identity inside) */
    int has_reply;                        /* out */
    int32_t first, last;                  /* out: the key's window */
};

/* ---- v2 packages (PNPRE002) */

/* Encrypts as rm_pkg_encrypt, to a v2 bundle (paired or drop), signed by sender (a v2 private identity), carrying
 * the public bundle at reply_path inside when it isn't NULL. 0, or -1 with err. */
int rm_env_encrypt(const char *const *in_paths, int nin, const char *out_path, const char *bundle_path,
                   const struct rm_bundle *b, uint32_t idx, const struct rm_id *sender, const char *reply_path,
                   uint64_t size, int force, struct pnp_rng *rng, char *err, size_t errlen);

/* What decrypting a v2 package needs and finds. Paired (a private bundle made for one identity): the sender in the
 * sealed header must have that identity's v2 fingerprint, or the package is refused before its container is read;
 * drop: whoever signed it is reported. Then pass 1 checks the tag and the signature over the encrypted container
 * (nothing decrypted), pass 2 decrypts into part files, and the outputs are put in place only if pass 2 read the
 * same bytes. A paired key's slot is then destroyed; a drop key stays (and one whose time is over is destroyed
 * instead, the package refused). */
struct rm_env_info {
    const char *sender_path, *reply_path; /* in (drop: the sender's public identity; either: the reply bundle) */
    struct rm_id sender;                  /* out: who signed it */
    int has_reply, drop, multi;           /* out */
    int32_t first, last;                  /* out: a drop key's window */
};
int rm_env_decrypt(const char *pkg_path, const char *bkey_path, const uint8_t *key, const char *out_path, int force,
                   int verify, char **files, struct rm_env_info *ei, char *err, size_t errlen);

#endif
