/* Fuzzing PNP Remote's file readers (src/remote.c, src/rsign.c, src/words.c): identities, bundles and drop
 * bundles, private bundles, packages, signatures, signed messages, identities as text, lists of files and
 * fingerprints typed or pasted (--expect) all arrive from someone else (a correspondent, an anonymous sender, or
 * whoever is in between), and so do retired Remote v1 files, which every reader must refuse. The first byte picks
 * the reader; the rest is the file.
 * Inputs are small (fuzz-run's -max_len), so bundles and packages, which are at least a megabyte, exercise their
 * header and size checks; identities are parsed whole. */
#define _GNU_SOURCE
#include "remote.h"
#include "rsign.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    int fd = memfd_create("remote", MFD_CLOEXEC);
    if (fd < 0 || write(fd, data + 1, size - 1) != (ssize_t)(size - 1)) {
        if (fd >= 0)
            close(fd);
        return 0;
    }
    char path[64], err[1024];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    switch (data[0] % 11) {
    case 0: {
        struct rm_id id;
        if (rm_id_read(&id, path, NULL, err, sizeof err) == 0) {
            /* a label that came through is 1-64 bytes and terminated */
            size_t l = strlen(id.label);
            if (l < 1 || l > RM_LABEL_MAX)
                abort();
            uint8_t fp[RM_FP_LEN];
            char s[RM_FP_STR], shown[RM_SHOWN];
            rm_id_fp(&id, fp);
            rm_fp_str(fp, s);
            if (strlen(s) != RM_FP_STR - 1)
                abort();
            /* a name as shown: no control character left (C0, DEL, C1) */
            for (const unsigned char *q = (const unsigned char *)rm_shown(id.label, shown); *q; q++)
                if (*q < 0x20 || *q == 0x7f || (q[0] == 0xc2 && q[1] >= 0x80 && q[1] < 0xa0))
                    abort();
        }
        break;
    }
    case 1: {
        struct rm_bundle b;
        if (rm_bundle_read(path, &b, err, sizeof err) == 0 &&
            (b.count < 1 || b.count > RM_MAX_KEYS || (b.drop && (b.days < 1 || b.days > RM_DROP_DAYS_MAX))))
            abort();
        break;
    }
    case 2: {
        struct rm_bkey k;
        uint8_t states[RM_MAX_KEYS];
        if (rm_bkey_read(path, &k, states, sizeof states, err, sizeof err) == 0 &&
            (k.count < 1 || k.count > RM_MAX_KEYS || (k.drop && (k.days < 1 || k.grace > RM_GRACE_MAX))))
            abort();
        break;
    }
    case 3: {
        struct rm_pkg p;
        if (rm_pkg_peek(path, &p, err, sizeof err) == 0 && (p.n < RM_PKG_MIN_N || p.n > RM_PKG_MAX_N))
            abort();
        break;
    }
    case 4: { /* a signature block (a .pnp-rsig) */
        struct rs_info in;
        if (rs_parse(data + 1, size - 1, &in, err, sizeof err) == 0) {
            size_t l = strlen(in.label);
            if (l < 1 || l > RM_LABEL_MAX || (in.kind != RS_KIND_FILE && in.kind != RS_KIND_TEXT) ||
                size - 1 != RS_LEN2)
                abort();
            uint8_t d[RM_DG] = {0};
            (void)rs_check(data + 1, size - 1, d);
        }
        break;
    }
    case 5: { /* a signed message as text: what comes out must be canonical, and armoring it again reads back */
        char *msg = NULL, *c = NULL;
        size_t ml, cl, sl;
        uint8_t *sig = malloc(RS_LEN2);
        if (sig && rs_dearmor_message((const char *)data + 1, size - 1, &msg, &ml, sig, &sl, err, sizeof err) == 0) {
            if (strlen(msg) != ml || rs_canon(msg, ml, &c, &cl, err, sizeof err) < 0 || cl != ml || memcmp(c, msg, ml) ||
                sl != RS_LEN2)
                abort();
            char *again = rs_armor_message(msg, ml, sig, sl), *m2 = NULL;
            uint8_t *s2 = malloc(RS_LEN2);
            size_t l2, sl2;
            if (!again || !s2 || rs_dearmor_message(again, strlen(again), &m2, &l2, s2, &sl2, err, sizeof err) < 0 ||
                l2 != ml || memcmp(m2, msg, ml) || sl2 != sl || memcmp(s2, sig, sl))
                abort();
            free(again), free(m2), free(s2);
        }
        free(msg), free(c), free(sig);
        break;
    }
    case 7: { /* a multi-file package's list of files (inside the container) */
        struct rm_list l;
        int r = rm_list_parse(data + 1, size - 1, &l, err, sizeof err);
        if (r == 1) {
            if (l.count < 2 || l.count > RM_FILES_MAX || l.len > size - 1)
                abort();
            for (uint32_t i = 0; i < l.count; i++)
                if (!rm_name_ok(l.names[i], strlen(l.names[i])) || strchr(l.names[i], '/'))
                    abort();
            rm_list_free(&l);
        }
        break;
    }
    case 8:
    case 9: { /* a retired Remote v1 file (by its magic): every reader refuses it, and says so */
        if (!rm_retired(data + 1, size - 1))
            break;
        struct rm_id id;
        struct rm_bundle b;
        struct rm_bkey k;
        struct rm_pkg p;
        struct rs_info in;
        if (rm_id_read(&id, path, NULL, err, sizeof err) == 0 || !strstr(err, "retired") ||
            rm_id_parse_pub(data + 1, size - 1, &id, "fuzz", err, sizeof err) == 0 || !strstr(err, "retired") ||
            rm_bundle_read(path, &b, err, sizeof err) == 0 || !strstr(err, "retired") ||
            rm_bkey_read(path, &k, NULL, 0, err, sizeof err) == 0 || !strstr(err, "retired") ||
            rm_pkg_peek(path, &p, err, sizeof err) == 0 || !strstr(err, "retired") ||
            rs_parse(data + 1, size - 1, &in, err, sizeof err) == 0 || !strstr(err, "retired"))
            abort();
        break;
    }
    case 6: { /* a public identity as text */
        struct rm_id id;
        if (rs_dearmor_id((const char *)data + 1, size - 1, &id, err, sizeof err) == 0) {
            size_t l = strlen(id.label);
            char *again = rs_armor_id(&id);
            struct rm_id id2;
            if (l < 1 || l > RM_LABEL_MAX || id.has_sk || !again ||
                rs_dearmor_id(again, strlen(again), &id2, err, sizeof err) < 0 || memcmp(id.pk, id2.pk, PNP_SLH_PK) ||
                memcmp(id.ed_pk, id2.ed_pk, PNP_ED_PK))
                abort();
            free(again);
        }
        break;
    }
    case 10: { /* a fingerprint typed or pasted (--expect): 128 hex digits or 40 words; what reads back writes back */
        char *t = malloc(size), w[RS_WORDS_MAX];
        uint8_t fp[RM_FP_LEN], fp2[RM_FP_LEN];
        if (!t)
            break;
        memcpy(t, data + 1, size - 1);
        t[size - 1] = 0;
        if (rs_fp_parse(t, fp, err, sizeof err) == 0) {
            rs_fp_words(fp, w);
            if (rs_fp_parse(w, fp2, err, sizeof err) < 0 || memcmp(fp, fp2, sizeof fp))
                abort();
        }
        free(t);
        break;
    }
    }
    close(fd);
    return 0;
}
