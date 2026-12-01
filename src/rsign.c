/* PNP Remote signatures and text forms (rsign.h). Computationally secure only.
 *
 * A signature block signs its own header (kind, date, signer's name and public key, the content's length) followed
 * by SHA3-512 of the content, with SLH-DSA-SHAKE-256s under the context "PNP Remote signature v1" (FIPS 205 pure
 * signing: the context goes into what is signed, so a block can never pass for a bundle's or a package's
 * signature, which use their own contexts; and the kind keeps a file signature and a message signature apart).
 *
 * The text forms follow the shape of OpenPGP's cleartext signatures (RFC 4880 section 7, docs/research.md): the
 * message as it is, lines starting with "-" escaped as "- -", then base64 (RFC 4648) between marker lines. The
 * readable lines above the base64 (who signed, the fingerprint, the date) are rebuilt from the block when reading
 * and must match exactly, so what a person reads in the text is what the signature covers. */
#define _GNU_SOURCE
#include "rsign.h"

#include "group.h"
#include "keccak.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char CTX_SIG[] = "PNP Remote signature v1";
static const char CTX_SIG2[] = "PNP Remote signature v2";
static const char BEGIN_MESSAGE[] = "-----BEGIN PNP SIGNED MESSAGE-----";
static const char BEGIN_SIG[] = "-----BEGIN PNP SIGNATURE-----";
const char RS_END_MESSAGE[] = "-----END PNP SIGNATURE-----";
static const char BEGIN_ID[] = "-----BEGIN PNP PUBLIC IDENTITY-----";
const char RS_END_ID[] = "-----END PNP PUBLIC IDENTITY-----";
static const char ALG[] = "PNP Remote, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s)";
static const char ALG2[] = "PNP Remote v2, COMPUTATIONAL SECURITY (SLH-DSA-SHAKE-256s + Ed25519)";
#define DAY_MAX 2932896 /* 9999-12-31 */

static void put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}
static uint32_t get32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}
static uint64_t get64(const uint8_t *p) { return get32(p) | (uint64_t)get32(p + 4) << 32; }

/* ---- hashing */

void rs_hash_buf(const void *b, size_t n, uint8_t digest[64]) { pnp_sha3_512(digest, b, n); }

int rs_hash_fd(int fd, uint8_t digest[64], uint64_t *len)
{
    struct pnp_keccak s;
    uint8_t buf[65536];
    uint64_t total = 0;
    pnp_keccak_init(&s, PNP_SHA3_512_RATE, 0x06);
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return -1;
        if (r == 0)
            break;
        pnp_keccak_absorb(&s, buf, (size_t)r);
        total += (uint64_t)r;
    }
    pnp_keccak_squeeze(&s, digest, 64);
    *len = total;
    return 0;
}

/* ---- the signature block */

/* what SLH-DSA signs (v1): the block's header, then the content's digest */
static void signed_part(const uint8_t hdr[RS_HDR], const uint8_t digest[64], uint8_t m[RS_HDR + 64])
{
    memcpy(m, hdr, RS_HDR);
    memcpy(m + RS_HDR, digest, 64);
}

/* what the composite signs (v2): SHA3-512 of the block's header || the content's digest */
static void signed_digest2(const uint8_t hdr[RS_HDR2], const uint8_t digest[64], uint8_t d[64])
{
    uint8_t m[RS_HDR2 + 64];
    memcpy(m, hdr, RS_HDR2);
    memcpy(m + RS_HDR2, digest, 64);
    pnp_sha3_512(d, m, sizeof m);
}

/* the header fields both versions share, from the kind on: kind (8), made (9), name (13), SLH-DSA key (78); then
 * v1: length (142); v2: Ed25519 key (142), length (174) */
int rs_sign(uint8_t *out, size_t *outlen, int ver, int kind, const uint8_t digest[64], uint64_t len,
            const struct rm_id *signer, struct pnp_rng *rng, char *err, size_t errlen)
{
    uint8_t m[RS_HDR + 64], rnd[PNP_SLH_N], d[64];
    size_t ll = strlen(signer->label);
    if (!signer->has_sk || ll < 1 || ll > RM_LABEL_MAX || (ver == 2 && signer->ver != 2)) {
        snprintf(err, errlen, "signing needs a private identity%s", ver == 2 ? " (v2)" : "");
        return -1;
    }
    size_t hl = ver == 2 ? RS_HDR2 : RS_HDR;
    memset(out, 0, hl);
    memcpy(out, ver == 2 ? RS_MAGIC2 : RS_MAGIC, RM_MAGIC_LEN);
    out[8] = (uint8_t)kind;
    put32(out + 9, (uint32_t)grp_today(0));
    out[13] = (uint8_t)ll;
    memcpy(out + 14, signer->label, ll);
    memcpy(out + 14 + RM_LABEL_MAX, signer->pk, PNP_SLH_PK);
    if (ver == 2) {
        memcpy(out + 14 + RM_LABEL_MAX + PNP_SLH_PK, signer->ed_pk, PNP_ED_PK);
        put64(out + RS_HDR2 - 8, len);
        signed_digest2(out, digest, d);
        *outlen = RS_LEN2;
        return rm_csign(out + RS_HDR2, CTX_SIG2, d, signer, rng, err, errlen);
    }
    put64(out + RS_HDR - 8, len);
    if (pnp_rng_fill(rng, rnd, sizeof rnd, err, errlen) < 0)
        return -1;
    signed_part(out, digest, m);
    pnp_slh_sign(out + RS_HDR, m, sizeof m, (const uint8_t *)CTX_SIG, sizeof CTX_SIG - 1, signer->sk, rnd);
    explicit_bzero(rnd, sizeof rnd);
    *outlen = RS_LEN;
    return 0;
}

int rs_parse(const uint8_t *b, size_t n, struct rs_info *s, char *err, size_t errlen)
{
    memset(s, 0, sizeof *s);
    int ver = n >= RM_MAGIC_LEN && !memcmp(b, RS_MAGIC, RM_MAGIC_LEN)    ? 1
              : n >= RM_MAGIC_LEN && !memcmp(b, RS_MAGIC2, RM_MAGIC_LEN) ? 2
                                                                         : 0;
    if (!ver) {
        snprintf(err, errlen, "not a PNP Remote signature (or one from a newer pnp)");
        return -1;
    }
    size_t want = ver == 2 ? RS_LEN2 : RS_LEN;
    if (n != want) {
        snprintf(err, errlen, "damaged signature (%zu bytes, not %zu)", n, want);
        return -1;
    }
    uint8_t ll = b[13];
    const uint8_t *label = b + 14;
    /* a NUL inside the name would show a shorter name than the one signed; the padding must be zeros */
    int bad = b[8] != RS_KIND_FILE && b[8] != RS_KIND_TEXT;
    bad |= ll == 0 || ll > RM_LABEL_MAX || memchr(label, 0, ll) != NULL;
    for (size_t i = ll; !bad && i < RM_LABEL_MAX; i++)
        bad |= label[i] != 0;
    if (bad) {
        snprintf(err, errlen, "damaged signature (its kind or signer's name)");
        return -1;
    }
    s->ver = ver;
    s->kind = b[8];
    s->created = (int32_t)get32(b + 9);
    memcpy(s->label, label, ll);
    memcpy(s->pk, b + 14 + RM_LABEL_MAX, PNP_SLH_PK);
    if (ver == 2)
        memcpy(s->ed_pk, b + 14 + RM_LABEL_MAX + PNP_SLH_PK, PNP_ED_PK);
    s->len = get64(b + (ver == 2 ? RS_HDR2 : RS_HDR) - 8);
    return 0;
}

int rs_check(const uint8_t *b, size_t n, const uint8_t digest[64])
{
    struct rs_info in;
    char err[128];
    if (rs_parse(b, n, &in, err, sizeof err) < 0)
        return 0;
    if (in.ver == 2) {
        uint8_t d[64];
        signed_digest2(b, digest, d);
        return rm_cverify(b + RS_HDR2, CTX_SIG2, d, in.pk, in.ed_pk);
    }
    uint8_t m[RS_HDR + 64];
    signed_part(b, digest, m);
    return pnp_slh_verify(b + RS_HDR, PNP_SLH_SIG, m, sizeof m, (const uint8_t *)CTX_SIG, sizeof CTX_SIG - 1, in.pk);
}

/* ---- text: lines, base64 */

static int blank(char c) { return c == ' ' || c == '\t' || c == '\r'; }

/* the next line of text at *pos (without its "\n" and trailing blanks): 1, or 0 at the end */
static int next_line(const char *t, size_t n, size_t *pos, const char **line, size_t *len)
{
    if (*pos >= n)
        return 0;
    const char *s = t + *pos, *nl = memchr(s, '\n', n - *pos);
    size_t l = nl ? (size_t)(nl - s) : n - *pos;
    *pos += l + (nl != NULL);
    while (l && blank(s[l - 1]))
        l--;
    *line = s, *len = l;
    return 1;
}

static int is_line(const char *l, size_t len, const char *want) { return len == strlen(want) && !memcmp(l, want, len); }

/* a growing string */
struct sb {
    char *p;
    size_t n, cap;
    int oom;
};
static void sb_add(struct sb *b, const char *s, size_t n)
{
    if (b->oom)
        return;
    if (b->n + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < b->n + n + 1)
            cap *= 2;
        char *q = realloc(b->p, cap);
        if (!q) {
            b->oom = 1;
            return;
        }
        b->p = q, b->cap = cap;
    }
    if (!b->p) { /* can't happen (cap > 0 means p was allocated), but says so to the analyzer */
        b->oom = 1;
        return;
    }
    if (n)
        memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}
static void sb_adds(struct sb *b, const char *s) { sb_add(b, s, strlen(s)); }
static char *sb_done(struct sb *b)
{
    if (b->oom || !b->p) {
        free(b->p);
        return NULL;
    }
    return b->p;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *rs_b64(const uint8_t *b, size_t n)
{
    char *out = malloc((n + 2) / 3 * 4 + 1), *o = out;
    if (!out)
        return NULL;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)b[i] << 16 | (i + 1 < n ? (uint32_t)b[i + 1] << 8 : 0) | (i + 2 < n ? b[i + 2] : 0);
        *o++ = B64[v >> 18 & 63];
        *o++ = B64[v >> 12 & 63];
        *o++ = i + 1 < n ? B64[v >> 6 & 63] : '=';
        *o++ = i + 2 < n ? B64[v & 63] : '=';
    }
    *o = 0;
    return out;
}

/* strict base64: exactly want bytes, padding only at the end, unused bits zero (so a text form has one spelling) */
static int unb64(const char *s, size_t n, uint8_t *out, size_t want)
{
    if (n % 4 || n / 4 * 3 < want || n / 4 * 3 - want > 2 || n != (want + 2) / 3 * 4)
        return -1;
    /* the last group must carry exactly this much padding: with less it would decode past want bytes (out holds
     * only want), with more it would decode fewer */
    int need_pad = (int)(n / 4 * 3 - want);
    size_t o = 0;
    for (size_t i = 0; i < n; i += 4) {
        uint32_t v = 0;
        int pad = 0;
        for (int j = 0; j < 4; j++) {
            const char *p = s[i + j] ? strchr(B64, s[i + j]) : NULL;
            if (s[i + j] == '=' && i + 4 == n && j >= 2) {
                pad++;
                v <<= 6;
                continue;
            }
            if (!p || pad)
                return -1;
            v = v << 6 | (uint32_t)(p - B64);
        }
        if (i + 4 == n && pad != need_pad)
            return -1;
        uint8_t t[3] = {(uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
        for (int j = 0; j < 3 - pad; j++)
            out[o++] = t[j];
        if ((pad == 1 && t[2]) || (pad == 2 && (t[1] || t[2])))
            return -1;
    }
    return o == want ? 0 : -1;
}

/* appends base64 of b in lines of 64 */
static void b64_lines(struct sb *sb, const uint8_t *b, size_t n)
{
    char *e = rs_b64(b, n);
    if (!e) {
        sb->oom = 1;
        return;
    }
    for (size_t i = 0, l = strlen(e); i < l; i += 64) {
        sb_add(sb, e + i, l - i < 64 ? l - i : 64);
        sb_add(sb, "\n", 1);
    }
    free(e);
}

/* a name as the readable lines show it: control characters as "?", no trailing blanks (it's a line of its own) */
static void shown_name(const char *label, char out[RM_LABEL_MAX + 1])
{
    snprintf(out, RM_LABEL_MAX + 1, "%s", label);
    for (unsigned char *p = (unsigned char *)out; *p; p++)
        if (*p < 0x20 || *p == 0x7f)
            *p = '?';
        else if (p[0] == 0xc2 && p[1] >= 0x80 && p[1] < 0xa0)
            p[0] = '?', p[1] = '?';
    size_t l = strlen(out);
    while (l && blank(out[l - 1]))
        out[--l] = 0;
}

static void day_str(int32_t day, char out[16])
{
    if (day < 0 || day > DAY_MAX)
        snprintf(out, 16, "?");
    else
        grp_day_str(day, out);
}

/* the readable lines above a block's base64 (each ending in "\n") */
static void info_lines(struct sb *sb, int id, int ver, const char *label, const uint8_t pk[PNP_SLH_PK],
                       const uint8_t ed_pk[PNP_ED_PK], int32_t created)
{
    char name[RM_LABEL_MAX + 1], fps[80], day[16], line[512], words[RS_WORDS_MAX + 16] = "";
    uint8_t fp[RM_FP_LEN];
    shown_name(label, name);
    if (ver == 2) { /* v2: the same fingerprint again in words (v1's text form stays as it was) */
        rm_fingerprint2(pk, ed_pk, fp);
        strcpy(words, "Words: ");
        rs_fp_words(fp, words + 7);
        strcat(words, "\n");
    } else {
        rm_fingerprint(pk, fp);
    }
    rm_fp_str(fp, fps);
    day_str(created, day);
    snprintf(line, sizeof line, "%s: %s\n%s: %s\nFingerprint: %s\n%s%s: %s\n", id ? "Identity" : "Signature",
             ver == 2 ? ALG2 : ALG, id ? "Name" : "Signer", name, fps, words, id ? "Made" : "Date", day);
    sb_adds(sb, line);
}

/* ---- signed messages */

int rs_canon(const char *in, size_t n, char **out, size_t *outlen, char *err, size_t errlen)
{
    if (n > RS_TEXT_MAX) {
        snprintf(err, errlen, "the message is too long to sign as text (at most 1 MiB): sign it as a file instead");
        return -1;
    }
    if (memchr(in, 0, n)) {
        snprintf(err, errlen, "the message has a zero byte in it (not text): sign it as a file instead");
        return -1;
    }
    char *o = malloc(n + 1);
    if (!o) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    size_t pos = 0, m = 0, keep = 0; /* keep: the length up to the end of the last non-empty line */
    const char *l;
    size_t ll;
    for (int first = 1; next_line(in, n, &pos, &l, &ll); first = 0) {
        if (!first)
            o[m++] = '\n';
        memcpy(o + m, l, ll);
        m += ll;
        if (ll)
            keep = m;
    }
    o[keep] = 0;
    if (!keep) {
        free(o);
        snprintf(err, errlen, "the message is empty");
        return -1;
    }
    *out = o, *outlen = keep;
    return 0;
}

char *rs_armor_message(const char *canon, size_t len, const uint8_t *sig, size_t siglen)
{
    struct sb sb = {0};
    struct rs_info in;
    char err[128];
    if (rs_parse(sig, siglen, &in, err, sizeof err) < 0)
        return NULL;
    sb_adds(&sb, BEGIN_MESSAGE);
    sb_add(&sb, "\n", 1);
    size_t pos = 0;
    const char *l;
    size_t ll;
    while (next_line(canon, len, &pos, &l, &ll)) {
        if (ll && l[0] == '-')
            sb_add(&sb, "- ", 2);
        sb_add(&sb, l, ll);
        sb_add(&sb, "\n", 1);
    }
    sb_adds(&sb, BEGIN_SIG);
    sb_add(&sb, "\n", 1);
    info_lines(&sb, 0, in.ver, in.label, in.pk, in.ed_pk, in.created);
    sb_add(&sb, "\n", 1);
    b64_lines(&sb, sig, siglen);
    sb_adds(&sb, RS_END_MESSAGE);
    sb_add(&sb, "\n", 1);
    return sb_done(&sb);
}

/* reads readable lines up to a blank line, then base64 up to the end line, into b: either want1 or want2 bytes
 * (the two versions' lengths), *got which; the readable lines go to info. 0, or -1 with err. */
static int read_block(const char *t, size_t n, size_t *pos, const char *end, struct sb *info, uint8_t *b,
                      size_t want1, size_t want2, size_t *got, char *err, size_t errlen)
{
    size_t want = want1 > want2 ? want1 : want2;
    const char *l;
    size_t ll;
    for (;;) {
        if (!next_line(t, n, pos, &l, &ll)) {
            snprintf(err, errlen, "damaged text: it ends early (copy it whole, up to its %s line)", end);
            return -1;
        }
        if (!ll)
            break;
        if (info->n > 1024) {
            snprintf(err, errlen, "damaged text: too many lines above the base64");
            return -1;
        }
        sb_add(info, l, ll);
        sb_add(info, "\n", 1);
    }
    struct sb enc = {0};
    int ok = 0;
    for (;;) {
        if (!next_line(t, n, pos, &l, &ll)) {
            snprintf(err, errlen, "damaged text: it ends early (copy it whole, up to its %s line)", end);
            break;
        }
        if (is_line(l, ll, end)) {
            ok = 1;
            break;
        }
        for (size_t i = 0; i < ll; i++) /* leading blanks too: some mail quoting indents */
            if (!blank(l[i]))
                sb_add(&enc, l + i, 1);
        if (enc.n > want / 3 * 4 + 8) {
            snprintf(err, errlen, "damaged text: more base64 than a signature holds");
            ok = 0;
            break;
        }
    }
    *got = enc.n == (want1 + 2) / 3 * 4 ? want1 : want2;
    if (ok && (enc.oom || unb64(enc.p ? enc.p : "", enc.n, b, *got) < 0)) {
        snprintf(err, errlen, "damaged text: its base64 doesn't decode (a character changed, or lines lost)");
        ok = 0;
    }
    free(enc.p);
    return ok ? 0 : -1;
}

int rs_dearmor_message(const char *text, size_t n, char **msg, size_t *mlen, uint8_t sig[RS_LEN2], size_t *siglen,
                       char *err, size_t errlen)
{
    size_t pos = 0;
    const char *l;
    size_t ll;
    *msg = NULL;
    do {
        if (!next_line(text, n, &pos, &l, &ll)) {
            snprintf(err, errlen, "no signed message found (it starts with the line %s)", BEGIN_MESSAGE);
            return -1;
        }
    } while (!is_line(l, ll, BEGIN_MESSAGE));
    struct sb m = {0}, info = {0}, want = {0};
    int ret = -1;
    for (int first = 1;; first = 0) {
        if (!next_line(text, n, &pos, &l, &ll)) {
            snprintf(err, errlen, "damaged signed message: it ends before its signature");
            goto out;
        }
        if (is_line(l, ll, BEGIN_SIG))
            break;
        if (ll && l[0] == '-') {
            if (ll < 2 || l[1] != ' ') {
                snprintf(err, errlen, "damaged signed message: a line starting with \"-\" wasn't escaped as \"- -\"");
                goto out;
            }
            l += 2, ll -= 2;
        }
        if (!first)
            sb_add(&m, "\n", 1);
        sb_add(&m, l, ll);
        if (m.n > RS_TEXT_MAX) {
            snprintf(err, errlen, "damaged signed message: longer than pnp signs (1 MiB)");
            goto out;
        }
    }
    while (m.n && m.p[m.n - 1] == '\n') /* trailing empty lines aren't part of the canonical message */
        m.p[--m.n] = 0;
    if (read_block(text, n, &pos, RS_END_MESSAGE, &info, sig, RS_LEN, RS_LEN2, siglen, err, errlen) < 0)
        goto out;
    struct rs_info in;
    if (rs_parse(sig, *siglen, &in, err, errlen) < 0)
        goto out;
    if (in.kind != RS_KIND_TEXT) {
        snprintf(err, errlen, "this signature is for a file, not for a message");
        goto out;
    }
    info_lines(&want, 0, in.ver, in.label, in.pk, in.ed_pk, in.created);
    if (m.oom || info.oom || want.oom) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (!info.p || strcmp(info.p, want.p) != 0) {
        snprintf(err, errlen, "the readable lines above the signature (signer, fingerprint, words, date) don't match the "
                              "signature itself: the text was changed");
        goto out;
    }
    if (in.len != m.n) {
        snprintf(err, errlen, "the message isn't the length that was signed: it was changed");
        goto out;
    }
    if (!m.p)
        sb_add(&m, "", 0);
    *msg = sb_done(&m);
    m.p = NULL;
    *mlen = in.len;
    ret = *msg ? 0 : -1;
out:
    free(m.p);
    free(info.p);
    free(want.p);
    return ret;
}

/* ---- public identities as text */

char *rs_armor_id(const struct rm_id *id)
{
    struct sb sb = {0};
    uint8_t b[RM_ID_PUB2_LEN];
    rm_id_pub_bytes(id, b);
    sb_adds(&sb, BEGIN_ID);
    sb_add(&sb, "\n", 1);
    info_lines(&sb, 1, id->ver, id->label, id->pk, id->ed_pk, id->created);
    sb_add(&sb, "\n", 1);
    b64_lines(&sb, b, rm_id_pub_len(id));
    sb_adds(&sb, RS_END_ID);
    sb_add(&sb, "\n", 1);
    return sb_done(&sb);
}

int rs_dearmor_id(const char *text, size_t n, struct rm_id *id, char *err, size_t errlen)
{
    size_t pos = 0;
    const char *l;
    size_t ll;
    memset(id, 0, sizeof *id);
    do {
        if (!next_line(text, n, &pos, &l, &ll)) {
            snprintf(err, errlen, "no public identity found (it starts with the line %s)", BEGIN_ID);
            return -1;
        }
    } while (!is_line(l, ll, BEGIN_ID));
    struct sb info = {0}, want = {0};
    uint8_t b[RM_ID_PUB2_LEN];
    size_t got;
    int ret = -1;
    if (read_block(text, n, &pos, RS_END_ID, &info, b, RM_ID_PUB_LEN, RM_ID_PUB2_LEN, &got, err, errlen) < 0 ||
        rm_id_parse_pub(b, got, id, "the text", err, errlen) < 0)
        goto out;
    info_lines(&want, 1, id->ver, id->label, id->pk, id->ed_pk, id->created);
    if (info.oom || want.oom || !info.p || strcmp(info.p, want.p) != 0) {
        snprintf(err, errlen, "the readable lines (name, fingerprint, words) don't match the identity itself: the text was "
                              "changed");
        memset(id, 0, sizeof *id);
        goto out;
    }
    ret = 0;
out:
    free(info.p);
    free(want.p);
    return ret;
}

int rs_text_kind(const char *text, size_t n)
{
    size_t pos = 0;
    while (pos < n && (blank(text[pos]) || text[pos] == '\n'))
        pos++;
    const char *l;
    size_t ll;
    if (!next_line(text, n, &pos, &l, &ll))
        return RS_T_NONE;
    return is_line(l, ll, BEGIN_MESSAGE) ? RS_T_MESSAGE : is_line(l, ll, BEGIN_ID) ? RS_T_ID : RS_T_NONE;
}
