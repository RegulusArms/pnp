/* PNP Remote signatures and text forms (rsign.c; docs/remote.md, docs/remote-format.md): a remote
 * identity signing a file (a detached .pnp-rsig) or a typed message (a signed message in text, to paste anywhere),
 * and a public identity written as text to share. Computationally secure only, like everything in PNP Remote: a
 * signature holds while any of its three parts does (SLH-DSA-SHAKE-256s, FIPS 205; ML-DSA-87, FIPS 204; ECDSA P-384,
 * FIPS 186-5), never part of the P = NP claim. */
#ifndef PNP_RSIGN_H
#define PNP_RSIGN_H

#include "remote.h"
#include "words.h"

#include <stddef.h>
#include <stdint.h>

static const char RS_MAGIC[RM_MAGIC_LEN] = {'P', 'N', 'P', 'R', 'G', '0', '0', '3'};
#define RS_KIND_FILE 1 /* a detached signature of a file */
#define RS_KIND_TEXT 2 /* the signature inside a signed message */

/* the signature block: magic, kind (1), made (LE32 days since 1970), signer's name length (1) and name (64,
 * zero-padded), signer's public keys (RM_PUB_LEN: SLH-DSA, P-384, ML-DSA), the signed content's length (LE64); then
 * a composite signature (RM_CSIG) of the digests (rm_dg) of that header || the content's digests, context "PNP Remote
 * signature v3" */
#define RS_HDR (RM_MAGIC_LEN + 1 + 4 + 1 + RM_LABEL_MAX + RM_PUB_LEN + 8) /* 2,791 */
#define RS_LEN (RS_HDR + RM_CSIG)                                        /* 37,306 */
#define RS_TEXT_MAX ((size_t)1 << 20) /* a signed message's text: at most 1 MiB */

struct rs_info {
    int kind;
    int32_t created;
    char label[RM_LABEL_MAX + 1];
    struct rm_pub pub;
    uint64_t len;
};

/* The digests (rm_dg: SHA3-512 || SHA-512) of a buffer, or of everything left in fd (len set to the bytes read; -1 on a read error, errno set) */
void rs_hash_buf(const void *b, size_t n, uint8_t digest[RM_DG]);
int rs_hash_fd(int fd, uint8_t digest[RM_DG], uint64_t *len);

/* Signs content (its digests and length) as signer (a private identity); hedged with fresh bytes from rng.
 * Several seconds. *outlen: RS_LEN. 0, or -1 with err. */
int rs_sign(uint8_t *out, size_t *outlen, int kind, const uint8_t digest[RM_DG], uint64_t len,
            const struct rm_id *signer, struct pnp_rng *rng, char *err, size_t errlen);
/* Reads a signature block's header (checks magic, kind, name, length). 0, or -1 with err. */
int rs_parse(const uint8_t *b, size_t n, struct rs_info *s, char *err, size_t errlen);
/* 1 if the block (n bytes, as rs_parse accepted) is valid for content with this digest under the public key(s) it
 * names, else 0. Whether that identity is trusted is the caller's question. */
int rs_check(const uint8_t *b, size_t n, const uint8_t digest[RM_DG]);

/* A message's canonical form, the bytes that are signed: lines split at "\n", each line's trailing spaces, tabs and
 * CRs removed, trailing empty lines dropped, joined with "\n" (no final newline). So line endings and trailing
 * blanks changed on the way (mail, chat) don't break the signature. Refuses empty text, a NUL byte, more than
 * RS_TEXT_MAX. *out malloc'd. 0, or -1 with err. */
int rs_canon(const char *in, size_t n, char **out, size_t *outlen, char *err, size_t errlen);
/* The signed message as text (malloc'd, NUL-terminated): the canonical message (dash-escaped), then the signature
 * block in base64 under a few readable lines (signer, fingerprint, date), which verifying requires to match. */
char *rs_armor_message(const char *canon, size_t len, const uint8_t *sig, size_t siglen);
/* Finds a signed message in text (anything before its first line and after its last is ignored) and takes it
 * apart: the canonical message (malloc'd, NUL-terminated) and the signature block. The signature itself isn't
 * checked here. 0, or -1 with err. */
int rs_dearmor_message(const char *text, size_t n, char **msg, size_t *mlen, uint8_t sig[RS_LEN], size_t *siglen,
                       char *err, size_t errlen);

/* A public identity as text (malloc'd), and reading one back from text (it must match its readable lines). */
char *rs_armor_id(const struct rm_id *id);
int rs_dearmor_id(const char *text, size_t n, struct rm_id *id, char *err, size_t errlen);

/* What a text holds, by its first line: RS_T_MESSAGE, RS_T_ID or 0 (the text must start with it, as pnp writes) */
enum { RS_T_NONE, RS_T_MESSAGE, RS_T_ID };
int rs_text_kind(const char *text, size_t n);
/* The line that ends each text form: reading a paste stops there */
extern const char RS_END_MESSAGE[], RS_END_ID[];

/* base64 (RFC 4648, with padding, no line breaks): malloc'd, NUL-terminated */
char *rs_b64(const uint8_t *b, size_t n);

#endif
