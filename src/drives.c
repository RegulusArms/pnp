/* The known-drives list (drives.h): $XDG_STATE_HOME/pnp/drives (~/.local/state/pnp/drives), "UUID<TAB>label" lines,
 * 0600 in a 0700 folder. A label is easy to copy (anyone can format a stick and call it KEYS), a filesystem UUID less
 * so by accident: a drive whose name is known but whose UUID isn't is shown as a stranger. Trust on first use, kept
 * per machine on purpose (docs/code-cylinder.md). */
#define _GNU_SOURCE
#include "drives.h"

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* the UUID of the filesystem holding path: the /dev/disk/by-uuid link whose device is the one path is on */
void pnp_drive_uuid(const char *path, char *out, size_t len)
{
    out[0] = 0;
#ifdef PNP_TEST
    const char *fake = getenv("PNP_TEST_UUIDS"); /* test hook: lines "PATH UUID" instead of the real devices */
    if (fake) {
        FILE *f = fopen(fake, "re");
        char line[PATH_MAX + 80];
        size_t pl = strlen(path);
        while (f && fgets(line, sizeof line, f))
            if (strncmp(line, path, pl) == 0 && line[pl] == ' ') {
                snprintf(out, len, "%.*s", (int)strcspn(line + pl + 1, "\n"), line + pl + 1);
                break;
            }
        if (f)
            fclose(f);
        return;
    }
#endif
    struct stat st;
    if (stat(path, &st) < 0)
        return;
    DIR *d = opendir("/dev/disk/by-uuid");
    struct dirent *e;
    while (d && (e = readdir(d))) {
        char p[PATH_MAX];
        struct stat dev;
        if (e->d_name[0] == '.' || snprintf(p, sizeof p, "/dev/disk/by-uuid/%s", e->d_name) >= (int)sizeof p)
            continue;
        size_t n = strlen(e->d_name);
        if (n < len && stat(p, &dev) == 0 && S_ISBLK(dev.st_mode) && dev.st_rdev == st.st_dev) {
            memcpy(out, e->d_name, n + 1); /* a UUID too long for out is never taken in part */
            break;
        }
    }
    if (d)
        closedir(d);
}

/* where the drives keys were written to are remembered */
static int drives_file(char *out, size_t len, int make_dir)
{
    const char *state = getenv("XDG_STATE_HOME"), *home = getenv("HOME");
    char dir[PATH_MAX];
    if (state && state[0] == '/')
        snprintf(dir, sizeof dir, "%s/pnp", state);
    else if (home && home[0] == '/')
        snprintf(dir, sizeof dir, "%s/.local/state/pnp", home);
    else
        return -1;
    if (make_dir) { /* each level, private to the user */
        for (char *p = dir + 1; *p; p++)
            if (*p == '/') {
                *p = 0;
                mkdir(dir, 0700);
                *p = '/';
            }
        mkdir(dir, 0700);
    }
    return snprintf(out, len, "%s/drives", dir) < (int)len ? 0 : -1;
}

int pnp_drive_known(const char *label, const char *uuid)
{
    char path[PATH_MAX], line[512];
    int seen = 0;
    if (drives_file(path, sizeof path, 0) < 0)
        return 0;
    FILE *f = fopen(path, "re");
    while (f && fgets(line, sizeof line, f)) {
        char *tab = strchr(line, '\t');
        if (!tab)
            continue;
        *tab = 0;
        tab[1 + strcspn(tab + 1, "\n")] = 0;
        if (strcmp(tab + 1, label) == 0) {
            if (strcmp(line, uuid) == 0) {
                seen = 1;
                break;
            }
            seen = -1;
        }
    }
    if (f)
        fclose(f);
    return seen;
}

int pnp_drive_remember(const char *uuid, const char *label)
{
    char path[PATH_MAX], line[512];
    if (!uuid[0] || pnp_drive_known(label, uuid) == 1)
        return 0;
    if (drives_file(path, sizeof path, 1) < 0)
        return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    int n = snprintf(line, sizeof line, "%s\t%s\n", uuid, label);
    int ok = fd >= 0 && n > 0 && n < (int)sizeof line && write(fd, line, (size_t)n) == n;
    if (fd >= 0)
        close(fd);
    return ok ? 0 : -1;
}
