/* Fuzzing PNP Remote's file readers (src/remote.c): identities, bundles, private bundles and packages all arrive from
 * someone else (a correspondent, or whoever is in between). The first byte picks the reader; the rest is the file.
 * Inputs are small (fuzz-run's -max_len), so bundles and packages, which are at least a megabyte, exercise their
 * header and size checks; identities are parsed whole. */
#define _GNU_SOURCE
#include "remote.h"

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
    switch (data[0] % 4) {
    case 0: {
        struct rm_id id;
        if (rm_id_read(&id, path, NULL, err, sizeof err) == 0) {
            /* a label that came through is 1-64 bytes and terminated */
            size_t l = strlen(id.label);
            if (l < 1 || l > RM_LABEL_MAX)
                abort();
            uint8_t fp[RM_FP_LEN];
            char s[80];
            rm_fingerprint(id.pk, fp);
            rm_fp_str(fp, s);
            if (strlen(s) != 79)
                abort();
        }
        break;
    }
    case 1: {
        struct rm_bundle b;
        if (rm_bundle_read(path, &b, err, sizeof err) == 0 && (b.count < 1 || b.count > RM_MAX_KEYS))
            abort();
        break;
    }
    case 2: {
        struct rm_bkey k;
        uint8_t states[RM_MAX_KEYS];
        if (rm_bkey_read(path, &k, states, sizeof states, err, sizeof err) == 0 && (k.count < 1 || k.count > RM_MAX_KEYS))
            abort();
        break;
    }
    case 3: {
        struct rm_pkg p;
        if (rm_pkg_peek(path, &p, err, sizeof err) == 0 && (p.n < RM_PKG_MIN_N || p.n > RM_PKG_MAX_N))
            abort();
        break;
    }
    }
    close(fd);
    return 0;
}
