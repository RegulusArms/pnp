/* Fuzzing the kill notice parser (kill_parse, src/kill.c): notices arrive as files and inside messages. And the
 * message frame parser (gmsg.c), which reads a kept .pnp-signed file someone passed on: the same bytes as a frame
 * whose group ID is bytes 8-24 (so the parser gets past that check), for member 1. */
#define _GNU_SOURCE
#include "gmsg.h"
#include "kill.h"

#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct kill_notice k;
    if (kill_parse(data, size, &k) == 0) {
        if (k.nsets > KILL_MAX_SETS || k.frame_len > size || k.nsig > GRP_MAX_MEMBERS)
            abort();
        for (int i = 0; i < k.nsig; i++)
            if (k.sig[i].len > size || (k.sig[i].kind != 1 && k.sig[i].kind != 2))
                abort();
        kill_free(&k);
    }
    int fd = size >= 24 ? memfd_create("frame", MFD_CLOEXEC) : -1;
    uint64_t at, len, pad;
    if (fd >= 0 && write(fd, data, size) == (ssize_t)size &&
        msg_frame_check(fd, size, data + 8, 1, &at, &len, &pad) == 0 && (at > size || len > size - at || pad > size - at - len))
        abort();
    if (fd >= 0)
        close(fd);
    return 0;
}
