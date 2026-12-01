/* The EFF large word list, and fingerprints written in it (words.h). */
#include "words.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

const char *const pnp_words[PNP_NWORDS] = {
#include "wordlist.h"
};
_Static_assert(sizeof pnp_words / sizeof *pnp_words == PNP_NWORDS, "the EFF large word list has 7776 words");

void rs_fp_words(const uint8_t fp[RS_FP_LEN], char *out)
{
    uint8_t v[RS_FP_LEN];
    unsigned digit[RS_FP_WORDS];
    memcpy(v, fp, sizeof v);
    for (int k = RS_FP_WORDS - 1; k >= 0; k--) { /* v = v / 7776, the remainder the next digit up from the least significant */
        uint32_t rem = 0;
        for (int i = 0; i < RS_FP_LEN; i++) {
            uint32_t cur = rem << 8 | v[i];
            v[i] = (uint8_t)(cur / PNP_NWORDS);
            rem = cur % PNP_NWORDS;
        }
        digit[k] = rem;
    }
    char *p = out;
    for (int k = 0; k < RS_FP_WORDS; k++)
        p += sprintf(p, "%s%s", k ? " " : "", pnp_words[digit[k]]);
}

static int hexval(int c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                                                                                       : -1;
}

int rs_fp_parse(const char *text, uint8_t fp[RS_FP_LEN], char *err, size_t errlen)
{
    /* 128 hex digits, any spaces between */
    size_t nh = 0;
    int all_hex = 1;
    for (const char *t = text; *t; t++) {
        if (*t == ' ' || *t == '\t' || *t == '\n' || *t == '\r')
            continue;
        if (hexval((unsigned char)*t) < 0 || nh >= 2 * RS_FP_LEN) {
            all_hex = 0;
            break;
        }
        if (nh % 2 == 0)
            fp[nh / 2] = 0;
        fp[nh / 2] = (uint8_t)(fp[nh / 2] << 4 | hexval((unsigned char)*t));
        nh++;
    }
    if (all_hex && nh == 2 * RS_FP_LEN)
        return 0;
    /* 40 words: v = v * 7776 + digit, in 65 bytes so that a value of 2^512 or more shows up in the top one */
    uint8_t v[RS_FP_LEN + 1] = {0};
    int nw = 0;
    for (const char *t = text; *t;) {
        while (*t == ' ' || *t == '\t' || *t == '\n' || *t == '\r')
            t++;
        if (!*t)
            break;
        char w[16];
        size_t wl = 0;
        while (*t && *t != ' ' && *t != '\t' && *t != '\n' && *t != '\r') {
            if (wl + 1 < sizeof w)
                w[wl] = (char)(*t >= 'A' && *t <= 'Z' ? *t - 'A' + 'a' : *t);
            wl++, t++;
        }
        if (wl + 1 > sizeof w) {
            snprintf(err, errlen, "not a fingerprint: give its 128 hex digits, or its 40 words");
            return -1;
        }
        w[wl] = 0;
        int d = -1;
        for (int i = 0; i < PNP_NWORDS && d < 0; i++)
            if (!strcmp(pnp_words[i], w))
                d = i;
        if (d < 0) {
            snprintf(err, errlen, "\"%s\" isn't one of the fingerprint words (check its spelling)", w);
            return -1;
        }
        if (++nw > RS_FP_WORDS)
            break;
        uint32_t carry = (uint32_t)d;
        for (int i = RS_FP_LEN; i >= 0; i--) {
            uint32_t cur = (uint32_t)v[i] * PNP_NWORDS + carry;
            v[i] = (uint8_t)cur;
            carry = cur >> 8;
        }
    }
    if (nw != RS_FP_WORDS) {
        snprintf(err, errlen, "not a fingerprint: give its 128 hex digits, or exactly 40 words");
        return -1;
    }
    if (v[0]) {
        snprintf(err, errlen, "those 40 words don't make a fingerprint (the value is too large: a word is wrong)");
        return -1;
    }
    memcpy(fp, v + 1, RS_FP_LEN);
    return 0;
}
