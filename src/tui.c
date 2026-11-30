/* The interactive mode: "pnp" alone in a terminal.
 *
 * A file browser for the current folder: move with the arrow keys, select files with Space, press Enter, and pnp
 * shows what it will do before doing it: which ciphertext and key files encrypting writes and where (the code
 * cylinder: a key drive, see docs/code-cylinder.md), or which key decrypting will use. Then it runs the same
 * pnp_encrypt() / pnp_decrypt() as the command line (main.c), so the files and checks are exactly the same.
 *
 * Plain libc: termios for raw keyboard input and ANSI escape sequences for the screen (no curses, to keep pnp
 * dependency-free). Nothing here touches pad or key bytes: it only reads the 26-byte headers of .pnp and key files
 * (format.h) to tell them apart and to match each ciphertext with its key by their shared ID.
 *
 * The code cylinder is looked for among the mounted drives in /media/$USER and /run/media/$USER (one labelled KEYS
 * is preferred, the name docs/code-cylinder.md uses), or any folder the user types. Keys are looked for at the top of
 * each of those and beside the ciphertext.
 *
 * A label is easy to copy: anyone can format a stick and call it KEYS, so keys written there would go to their
 * drive. So pnp remembers each drive it has written keys to by its filesystem UUID (set when the drive was
 * formatted), in $XDG_STATE_HOME/pnp/drives (~/.local/state/pnp/drives), and warns when a drive with a known name
 * has a UUID it hasn't seen under that name. Writing keys to it anyway adds it (a second key drive, a backup). */
#define _GNU_SOURCE
#include "courier.h"
#include "format.h"
#include "gcli.h"
#include "group.h"
#include "keys.h"
#include "pnp.h"
#include "protect.h"
#include "rcli.h"
#include "remote.h"
#include "rsign.h"
#include "fileio.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <termios.h>
#include <unistd.h>

#ifndef PNP_VERSION
#define PNP_VERSION "unknown"
#endif

extern volatile sig_atomic_t pnp_stop;
static volatile sig_atomic_t resized;

static const char *const BANNER[] = {
    "    ____  _   ______ ",
    "   / __ \\/ | / / __ \\",
    "  / /_/ /  |/ / /_/ /",
    " / ____/ /|  / ____/ ",
    "/_/   /_/ |_/_/      ",
};
#define BANNER_LINES 5
static const char TAGLINE[] = "p = np. now what?";

/* ---------------------------------------------------------------- the terminal */

static struct termios saved_tty;
static int raw_on, rows = 24, cols = 80, color = 1;

/* the screen is built in this buffer and written in one go, so it doesn't flicker */
static char *scr;
static size_t scr_len, scr_cap;

static void add(const char *s, size_t n)
{
    if (scr_len + n + 1 > scr_cap) {
        size_t cap = scr_cap ? scr_cap * 2 : 65536;
        while (cap < scr_len + n + 1)
            cap *= 2;
        char *p = realloc(scr, cap);
        if (!p)
            return; /* drop output rather than crash; the next draw tries again */
        scr = p;
        scr_cap = cap;
    }
    memcpy(scr + scr_len, s, n);
    scr_len += n;
}

static void adds(const char *s) { add(s, strlen(s)); }

static void flush_screen(void)
{
    for (size_t off = 0; off < scr_len;) {
        ssize_t w = write(STDOUT_FILENO, scr + off, scr_len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        off += (size_t)w;
    }
    scr_len = 0;
}

static void get_size(void)
{
    struct winsize w;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) == 0 && w.ws_row && w.ws_col) {
        rows = w.ws_row;
        cols = w.ws_col;
    }
}

static void on_winch(int sig)
{
    (void)sig;
    resized = 1;
}

/* raw input (each key as it's pressed, no echo, Ctrl-C as a key), the alternate screen, no cursor */
static void term_enter(void)
{
    if (raw_on || tcgetattr(STDIN_FILENO, &saved_tty) < 0)
        return;
    struct termios t = saved_tty;
    t.c_lflag &= (tcflag_t) ~(ECHO | ICANON | ISIG | IEXTEN);
    t.c_iflag &= (tcflag_t) ~(IXON | ICRNL | INLCR);
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSADRAIN, &t); /* not FLUSH: keys typed ahead are kept */
    raw_on = 1;
    adds("\033[?1049h\033[?25l");
    flush_screen();
    get_size();
}

static void term_leave(void)
{
    if (!raw_on)
        return;
    adds("\033[0m\033[?25h\033[?1049l");
    flush_screen();
    tcsetattr(STDIN_FILENO, TCSADRAIN, &saved_tty);
    raw_on = 0;
}

/* styles; colours are left out with NO_COLOR set (https://no-color.org) */
#define S_RESET "\033[0m"
#define S_BOLD "\033[1m"
#define S_DIM "\033[2m"
#define S_REV "\033[7m"
static const char *c_green(void) { return color ? "\033[32m" : ""; }
static const char *c_yellow(void) { return color ? "\033[33m" : ""; }
static const char *c_red(void) { return color ? "\033[31m" : ""; }
static const char *c_cyan(void) { return color ? "\033[36m" : ""; }

/* ---- writing lines: each a row of cells, clipped to the terminal's width */

static int row, col; /* where the next cell goes */

/* Appends text in a cell of width columns (-1: the rest of the line), padded with spaces, or cut short with "~".
 * File names come from disk and could hold escape sequences, so control characters (C0, DEL, and C1 written in
 * UTF-8) are shown as "?": a file name can never move the cursor or change the terminal. UTF-8 sequences count as
 * one column each. */
static void cell(const char *style, const char *text, int width)
{
    if (row >= rows)
        return;
    if (width < 0 || width > cols - col)
        width = cols - col;
    if (width <= 0)
        return;
    /* first pass: the width of the clean text */
    int len = 0;
    for (const unsigned char *p = (const unsigned char *)text; *p;) {
        int n = *p < 0x80 ? 1 : *p >= 0xf0 ? 4 : *p >= 0xe0 ? 3 : *p >= 0xc0 ? 2 : 1;
        for (int i = 1; i < n; i++)
            if ((p[i] & 0xc0) != 0x80)
                n = 1;
        p += n;
        len++;
    }
    int room = len > width ? width - 1 : width; /* columns for text; the last one gets "~" if cut */
    if (style)
        adds(style);
    int used = 0;
    for (const unsigned char *p = (const unsigned char *)text; *p && used < room; used++) {
        int n = *p < 0x80 ? 1 : *p >= 0xf0 ? 4 : *p >= 0xe0 ? 3 : *p >= 0xc0 ? 2 : 1;
        for (int i = 1; i < n; i++)
            if ((p[i] & 0xc0) != 0x80)
                n = 1;
        if (*p < 0x20 || *p == 0x7f || (n == 1 && *p >= 0x80) || (n == 2 && p[0] == 0xc2 && p[1] < 0xa0))
            add("?", 1);
        else
            add((const char *)p, (size_t)n);
        p += n;
    }
    if (len > width)
        add("~", 1), used++;
    for (; used < width; used++)
        add(" ", 1);
    if (style)
        adds(S_RESET);
    col += width;
}

/* a path: if it's too long, its start is cut ("~" + the end), since the end (the drive, the file) matters most */
static void cellp(const char *style, const char *path, int width)
{
    if (width < 0 || width > cols - col)
        width = cols - col;
    int len = 0;
    for (const unsigned char *p = (const unsigned char *)path; *p; p++)
        len += (*p & 0xc0) != 0x80;
    const char *s = path;
    if (len > width && width > 1) {
        for (int skip = len - width + 1; skip > 0 && *s; skip--)
            do
                s++;
            while ((*(const unsigned char *)s & 0xc0) == 0x80);
        char buf[PATH_MAX + 2];
        snprintf(buf, sizeof buf, "~%s", s);
        cell(style, buf, width);
        return;
    }
    cell(style, path, width);
}

static void cellf(const char *style, int width, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void cellf(const char *style, int width, const char *fmt, ...)
{
    char buf[PATH_MAX + 512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    cell(style, buf, width);
}

static void endl(void)
{
    if (row >= rows)
        return;
    adds(S_RESET "\033[K");
    if (row < rows - 1)
        adds("\r\n");
    row++;
    col = 0;
}

static void begin_screen(void)
{
    get_size();
    resized = 0;
    adds("\033[H");
    row = col = 0;
}

static void end_screen(void)
{
    while (row < rows)
        endl();
    flush_screen();
}

static void rule(void)
{
    char line[1024];
    int n = cols < (int)sizeof line - 1 ? cols : (int)sizeof line - 1;
    memset(line, '-', (size_t)n);
    line[n] = 0;
    cell(S_DIM, line, -1);
    endl();
}

/* ---- the keyboard */

static int unread = -1; /* a byte read ahead and given back (the editor's Esc handling): the next one read */

/* one byte from the terminal for pnp_key_decode (keys.c) */
static int stdin_byte(void *ctx, int wait_ms)
{
    (void)ctx;
    unsigned char c;
    if (unread >= 0) {
        int u = unread;
        unread = -1;
        return u;
    }
    if (wait_ms >= 0) {
        struct pollfd pf = {STDIN_FILENO, POLLIN, 0};
        if (poll(&pf, 1, wait_ms) <= 0)
            return PNP_KEY_EOF;
    }
    ssize_t r = read(STDIN_FILENO, &c, 1);
    if (r < 0 && errno == EINTR)
        return PNP_KEY_EINTR;
    return r == 1 ? c : PNP_KEY_EOF;
}

/* the next key, or K_NONE when interrupted (a resize, or a signal: check pnp_stop) */
static int read_key(void) { return pnp_key_decode(stdin_byte, NULL); }

/* ---------------------------------------------------------------- headers, drives and keys */

enum { H_NONE, H_CT, H_KEY, H_SHARE };

/* PNP Remote's files (rcli.c), told apart by their magics: none of them is ever a Native ciphertext or key */
enum { R_NONE, R_PKG, R_ID_PUB, R_ID_PRIV, R_BUNDLE, R_BKEY, R_RSIG, R_RTEXT, R_IDTEXT, R_DROP, R_DKEY, R_UPGRADE };

struct hdr {
    int kind, prot, num, count, version;
    uint8_t id[ID_LEN];
    int rkind;
};

/* Reads a file's header without blocking (a FIFO or device is skipped) and says what it is: the same parser
 * (pnp_hdr_parse, format.c) decrypting uses, so the browser never offers a file decrypting would refuse as damaged. */
static void peek(const char *path, struct hdr *h)
{
    memset(h, 0, sizeof *h);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0)
        return;
    struct stat st;
    struct pnp_hdr ph;
    uint8_t b[PNP_HDR_MAX];
    ssize_t n = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? read(fd, b, sizeof b) : -1;
    close(fd);
    if (n >= RM_MAGIC_LEN) {
        /* PNP Remote's files, v1 and v2: the kind, and the version (in h->version) */
        static const struct {
            const char *magic;
            int kind, ver;
        } rm[] = {
            {RM_MAGIC_PKG, R_PKG, 1},         {RM_MAGIC_PKG2, R_PKG, 1},       {RM_MAGIC_DPKG, R_PKG, 1},
            {RM_MAGIC_DPKG2, R_PKG, 1},       {RM_MAGIC_ENV, R_PKG, 2},        {RM_MAGIC_ID_PUB, R_ID_PUB, 1},
            {RM_MAGIC_ID_PUB2, R_ID_PUB, 2},  {RM_MAGIC_ID_PRIV, R_ID_PRIV, 1}, {RM_MAGIC_ID_PRIV_P, R_ID_PRIV, 1},
            {RM_MAGIC_ID_PRIV2, R_ID_PRIV, 2}, {RM_MAGIC_ID_PRIV_P2, R_ID_PRIV, 2}, {RM_MAGIC_BUNDLE, R_BUNDLE, 1},
            {RM_MAGIC_BUNDLE2, R_BUNDLE, 2},  {RM_MAGIC_BKEY, R_BKEY, 1},      {RM_MAGIC_BKEY_P, R_BKEY, 1},
            {RM_MAGIC_BKEY2, R_BKEY, 2},      {RM_MAGIC_BKEY_P2, R_BKEY, 2},   {RS_MAGIC, R_RSIG, 1},
            {RS_MAGIC2, R_RSIG, 2},           {RM_MAGIC_DROP, R_DROP, 1},      {RM_MAGIC_DROP2, R_DROP, 2},
            {RM_MAGIC_DKEY, R_DKEY, 1},       {RM_MAGIC_DKEY_P, R_DKEY, 1},    {RM_MAGIC_DKEY2, R_DKEY, 2},
            {RM_MAGIC_DKEY_P2, R_DKEY, 2},    {RM_MAGIC_UPGRADE, R_UPGRADE, 2},
        };
        for (size_t i = 0; i < sizeof rm / sizeof *rm && !h->rkind; i++)
            if (!memcmp(b, rm[i].magic, RM_MAGIC_LEN))
                h->rkind = rm[i].kind, h->version = rm[i].ver;
        if (!h->rkind) { /* the text forms (rsign.c): a signed message, a public identity */
            int t = rs_text_kind((const char *)b, (size_t)n);
            h->rkind = t == RS_T_MESSAGE ? R_RTEXT : t == RS_T_ID ? R_IDTEXT : R_NONE;
        }
        if (h->rkind)
            return;
    }
    if (n < 0 || pnp_hdr_parse(b, (size_t)n, (uint64_t)st.st_size, &ph) != PNP_HDR_OK)
        return;
    h->kind = ph.kind == PNP_H_CT ? H_CT : ph.kind == PNP_H_KEY ? H_KEY : H_SHARE;
    h->prot = ph.prot;
    h->version = ph.version;
    h->num = ph.num;
    h->count = ph.count;
    memcpy(h->id, ph.id, ID_LEN);
}

/* ---- where keys can go: [0] beside the file, then the drives found, then folders the user typed */

#define MAX_DEST 32
struct dest {
    char path[PATH_MAX];
    char name[256];
    int manual;
    char uuid[64]; /* the filesystem's UUID, "" when it can't be told (not a block device, or a typed folder) */
    int stranger;  /* a drive pnp wrote keys to before had this name, but not this UUID */
};
static struct dest dest[MAX_DEST];
static int ndest, cyl; /* cyl: the code cylinder in use (an index into dest) */
static char cyl_path[PATH_MAX]; /* remembered across rescans */

static void add_dest(const char *path, const char *name, int manual)
{
    if (ndest == MAX_DEST)
        return;
    for (int i = 1; i < ndest; i++)
        if (strcmp(dest[i].path, path) == 0)
            return;
    snprintf(dest[ndest].path, sizeof dest[ndest].path, "%s", path);
    snprintf(dest[ndest].name, sizeof dest[ndest].name, "%s", name);
    dest[ndest].manual = manual;
    ndest++;
}

/* the UUID of the filesystem holding path: the /dev/disk/by-uuid link whose device is the one path is on */
static void drive_uuid(const char *path, char *out, size_t len)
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

/* 1: label was seen with this uuid; -1: seen, but only with other UUIDs; 0: never seen */
static int known_drive(const char *label, const char *uuid)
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

/* keys were written to drive i: remember its name and UUID (once) */
static void remember_drive(int i)
{
    char path[PATH_MAX], line[512];
    if (i < 1 || i >= ndest || i >= MAX_DEST) /* beside the file (0) isn't a drive */
        return;
    if (!dest[i].uuid[0] || known_drive(dest[i].name, dest[i].uuid) == 1 || drives_file(path, sizeof path, 1) < 0)
        return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    int n = snprintf(line, sizeof line, "%s\t%s\n", dest[i].uuid, dest[i].name);
    if (fd >= 0 && n > 0 && n < (int)sizeof line && write(fd, line, (size_t)n) == n)
        dest[i].stranger = 0;
    if (fd >= 0)
        close(fd);
}

static void scan_dests(void)
{
    struct dest manual[MAX_DEST];
    int nmanual = 0;
    for (int i = 1; i < ndest; i++)
        if (dest[i].manual)
            manual[nmanual++] = dest[i];
    ndest = 1;
    snprintf(dest[0].path, sizeof dest[0].path, ".");
    snprintf(dest[0].name, sizeof dest[0].name, "beside the file");
    const char *user = getenv("USER");
    struct passwd *pw = user ? NULL : getpwuid(getuid());
    if (!user && pw)
        user = pw->pw_name;
    char bases[2][PATH_MAX];
    int nbases = 0;
#ifdef PNP_TEST
    const char *media = getenv("PNP_TEST_MEDIA");
    if (media) /* test hook: a folder standing in for /media/$USER */
        snprintf(bases[nbases++], PATH_MAX, "%s", media);
    else
#endif
        if (user) {
        snprintf(bases[nbases++], PATH_MAX, "/media/%s", user);
        snprintf(bases[nbases++], PATH_MAX, "/run/media/%s", user);
    }
    for (int b = 0; b < nbases; b++) {
        DIR *d = opendir(bases[b]);
        if (!d)
            continue;
        struct dirent *e;
        while ((e = readdir(d))) {
            char p[PATH_MAX];
            struct stat st;
            if (e->d_name[0] == '.' || snprintf(p, sizeof p, "%s/%s", bases[b], e->d_name) >= (int)sizeof p)
                continue;
            if (stat(p, &st) == 0 && S_ISDIR(st.st_mode))
                add_dest(p, e->d_name, 0);
        }
        closedir(d);
    }
    for (int i = 1; i < ndest; i++) { /* the drives found: are they the ones keys went to before? */
        drive_uuid(dest[i].path, dest[i].uuid, sizeof dest[i].uuid);
        dest[i].stranger = dest[i].uuid[0] && known_drive(dest[i].name, dest[i].uuid) == -1;
    }
    for (int i = 0; i < nmanual; i++)
        add_dest(manual[i].path, manual[i].name, 1);
    /* the cylinder: the one chosen before if it's still there, else a drive called KEYS, else the only drive */
    cyl = 0;
    for (int i = 1; i < ndest; i++)
        if (cyl_path[0] && strcmp(dest[i].path, cyl_path) == 0)
            cyl = i;
    for (int i = 1; i < ndest && !cyl; i++)
        if (strcasecmp(dest[i].name, "KEYS") == 0)
            cyl = i;
    if (!cyl && ndest == 2)
        cyl = 1;
}

static const char *dest_label(int i, char *buf, size_t len)
{
    if (i == 0)
        snprintf(buf, len, "beside the file (not on a code cylinder)");
    else
        snprintf(buf, len, "%s%s%s", dest[i].stranger ? "NOT the drive of that name pnp wrote keys to before: " : "",
                 dest[i].path, i == cyl ? "  (code cylinder)" : "");
    return buf;
}

/* ---- every key and share found on the drives and here */

struct keyfile {
    char path[PATH_MAX];
    struct hdr h;
    dev_t dev;
    ino_t ino;
};
static struct keyfile *keys;
static int nkeys, cap_keys;

static void index_dir(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d))) {
        char p[PATH_MAX];
        struct stat st;
        if (!strstr(e->d_name, ".key") || snprintf(p, sizeof p, "%s/%s", dir, e->d_name) >= (int)sizeof p ||
            stat(p, &st) < 0 || !S_ISREG(st.st_mode))
            continue;
        int dup = 0;
        for (int i = 0; i < nkeys && !dup; i++)
            dup = keys[i].dev == st.st_dev && keys[i].ino == st.st_ino;
        struct hdr h;
        if (dup || (peek(p, &h), h.kind != H_KEY && h.kind != H_SHARE))
            continue;
        if (nkeys == cap_keys) {
            int cap = cap_keys ? cap_keys * 2 : 64;
            struct keyfile *k = realloc(keys, (size_t)cap * sizeof *k);
            if (!k)
                break;
            keys = k;
            cap_keys = cap;
        }
        snprintf(keys[nkeys].path, sizeof keys[nkeys].path, "%s", strncmp(p, "./", 2) == 0 ? p + 2 : p);
        keys[nkeys].h = h;
        keys[nkeys].dev = st.st_dev;
        keys[nkeys].ino = st.st_ino;
        nkeys++;
    }
    closedir(d);
}

/* drives first, so a key on the code cylinder is preferred to a copy beside the file */
static void scan_keys(void)
{
    nkeys = 0;
    for (int i = 1; i < ndest; i++)
        index_dir(dest[i].path);
    index_dir(".");
}

/* one way to decrypt a ciphertext: a whole key, or a set of shares */
struct match {
    int whole;              /* the whole key (an index into keys), or -1 */
    int count, found;       /* shares: how many there are, and how many were found */
    int share[MAX_SHARES + 1]; /* by share number: an index into keys, or -1 */
    int prot;               /* a passphrase will be needed */
    char stem[256];         /* shares: their file name without the share number */
};

static int match_ok(const struct match *m) { return m->whole >= 0 || (m->count && m->found == m->count); }

/* a share's file name without its folder and its number: NAME.key.2 -> NAME.key */
static void share_stem(const char *path, char *out, size_t len)
{
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    size_t n = strlen(b) < len ? strlen(b) : len - 1;
    memcpy(out, b, n);
    out[n] = 0;
    char *dot = strrchr(out, '.');
    if (dot && dot[1] && strspn(dot + 1, "0123456789") == strlen(dot + 1))
        *dot = 0;
}

/* Every way to decrypt the ciphertext with this ID from the keys found, complete ones first (drives before the
 * current folder, as scan_keys found them). One container can have several keys: its file's, hidden files' and
 * decoys (docs/hidden.md), all with its ID. Shares of different keys can't be told apart by their headers, so
 * shares are grouped by name (NAME.1, NAME.2... on any drive). Returns how many, at most max. */
#define MAX_CAND 8
static int find_keys(const uint8_t id[ID_LEN], struct match *c, int max)
{
    int n = 0;
    for (int i = 0; i < nkeys; i++) {
        const struct hdr *h = &keys[i].h;
        char stem[256];
        int j = -1;
        if (memcmp(h->id, id, ID_LEN) != 0)
            continue;
        if (h->kind == H_SHARE) {
            share_stem(keys[i].path, stem, sizeof stem);
            for (int q = 0; q < n && j < 0; q++)
                if (c[q].whole < 0 && c[q].count == h->count && c[q].share[h->num] < 0 && !strcmp(c[q].stem, stem))
                    j = q;
        }
        if (j < 0) {
            if (n == max)
                continue;
            j = n++;
            c[j].whole = -1;
            c[j].count = c[j].found = c[j].prot = 0;
            c[j].stem[0] = 0;
            for (int s = 0; s <= MAX_SHARES; s++)
                c[j].share[s] = -1;
        }
        c[j].prot |= h->prot;
        if (h->kind == H_KEY) {
            c[j].whole = i;
        } else {
            snprintf(c[j].stem, sizeof c[j].stem, "%s", stem);
            c[j].count = h->count;
            c[j].share[h->num] = i;
            c[j].found++;
        }
    }
    for (int i = 1; i < n; i++) /* complete ones first, otherwise in the order found (a stable insertion sort) */
        for (int j = i; j > 0 && match_ok(&c[j]) && !match_ok(&c[j - 1]); j--) {
            struct match t = c[j];
            c[j] = c[j - 1], c[j - 1] = t;
        }
    return n;
}

/* how many complete ways there are (they come first) */
static int count_ok(const struct match *c, int n)
{
    int k = 0;
    while (k < n && match_ok(&c[k]))
        k++;
    return k;
}

/* the way the browser and the decrypt screen use: the choice-th complete one (or the first found) */
static int find_key_n(const uint8_t id[ID_LEN], struct match *m, int choice)
{
    struct match c[MAX_CAND];
    int n = find_keys(id, c, MAX_CAND), ok = count_ok(c, n);
    if (!n) {
        memset(m, 0, sizeof *m);
        m->whole = -1;
        for (int s = 0; s <= MAX_SHARES; s++)
            m->share[s] = -1;
        return 0;
    }
    *m = c[ok && choice < ok ? choice : 0];
    return ok;
}

static void find_key(const uint8_t id[ID_LEN], struct match *m) { find_key_n(id, m, 0); }

/* the key files a match decrypts with, for pnp_decrypt; returns how many */
static int match_paths(const struct match *m, char **out)
{
    if (m->whole >= 0) {
        out[0] = keys[m->whole].path;
        return 1;
    }
    int n = 0;
    for (int s = 1; s <= m->count; s++)
        if (m->share[s] >= 0)
            out[n++] = keys[m->share[s]].path;
    return n;
}

/* ---------------------------------------------------------------- the folder */

struct entry {
    char name[256];
    int dir, sel;
    int keych; /* a ciphertext with several keys found: which one decrypting uses (find_key_n) */
    off_t size;
    struct hdr h;
};
static struct entry *ents;
static int nents, cap_ents, cur, top, show_hidden;
static char status[512];
static const char *status_style;

static void set_status(const char *style, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void set_status(const char *style, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(status, sizeof status, fmt, ap);
    va_end(ap);
    status_style = style;
}

static int ends_with(const char *s, const char *suffix)
{
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && strcmp(s + a - b, suffix) == 0;
}

static int cmp_entries(const void *pa, const void *pb)
{
    const struct entry *a = pa, *b = pb;
    if (strcmp(a->name, "..") == 0 || strcmp(b->name, "..") == 0)
        return strcmp(a->name, "..") == 0 ? -1 : 1;
    if (a->dir != b->dir)
        return b->dir - a->dir;
    int c = strcasecmp(a->name, b->name);
    return c ? c : strcmp(a->name, b->name);
}

static void load_dir(void)
{
    char here[PATH_MAX];
    nents = 0;
    DIR *d = opendir(".");
    if (!d) {
        set_status(c_red(), "can't read this folder: %s", strerror(errno));
        return;
    }
    int root = getcwd(here, sizeof here) && strcmp(here, "/") == 0;
    struct dirent *e;
    for (int first = 1;; first = 0) {
        const char *name;
        if (first) {
            if (root)
                continue;
            name = "..";
        } else {
            if (!(e = readdir(d)))
                break;
            name = e->d_name;
            if (!strcmp(name, ".") || !strcmp(name, "..") || (name[0] == '.' && !show_hidden))
                continue;
        }
        if (nents == cap_ents) {
            int cap = cap_ents ? cap_ents * 2 : 256;
            struct entry *p = realloc(ents, (size_t)cap * sizeof *p);
            if (!p)
                break;
            ents = p;
            cap_ents = cap;
        }
        struct entry *en = &ents[nents];
        memset(en, 0, sizeof *en);
        snprintf(en->name, sizeof en->name, "%s", name);
        struct stat st;
        if (stat(name, &st) == 0) {
            en->dir = S_ISDIR(st.st_mode);
            en->size = st.st_size;
            if (S_ISREG(st.st_mode) && (ends_with(name, ".pnp") || strstr(name, ".key") || strstr(name, ".pnp-id") ||
                                       strstr(name, ".pnp-bundle") || strstr(name, ".pnp-rsig") ||
                                       strstr(name, ".pnp-drop")))
                peek(name, &en->h);
        }
        nents++;
    }
    closedir(d);
    qsort(ents, (size_t)nents, sizeof *ents, cmp_entries);
    if (cur >= nents)
        cur = nents ? nents - 1 : 0;
}

static void refresh_all(void)
{
    scan_dests();
    scan_keys();
    load_dir();
}

/* an ordinary file pnp can encrypt: regular, and not already a ciphertext or a key */
static int is_plain(const struct entry *e)
{
    struct stat st;
    return !e->dir && e->h.kind == H_NONE && stat(e->name, &st) == 0 && S_ISREG(st.st_mode);
}

static void human(off_t n, char *b, size_t len)
{
    static const char *const unit[] = {"B", "KB", "MB", "GB", "TB"};
    double v = (double)n;
    int u = 0;
    while (v >= 1000 && u < 4)
        v /= 1000, u++;
    if (u == 0)
        snprintf(b, len, "%lld B", (long long)n);
    else
        snprintf(b, len, "%.1f %s", v, unit[u]);
}

/* the decrypted file's name: FILE.pnp -> FILE, anything else -> NAME.decrypted */
static void out_name(const char *ct, char *buf, size_t len)
{
    if (ends_with(ct, ".pnp") && strlen(ct) > 4)
        snprintf(buf, len, "%.*s", (int)(strlen(ct) - 4), ct);
    else
        snprintf(buf, len, "%s.decrypted", ct);
}

/* ---------------------------------------------------------------- the screens */

static void header(const char *title)
{
    if (rows >= 28) {
        for (int i = 0; i < BANNER_LINES; i++) {
            cell(c_cyan(), BANNER[i], 22);
            if (i == BANNER_LINES - 1)
                cellf(S_DIM, -1, "   %s   pnp %s", TAGLINE, PNP_VERSION);
            endl();
        }
    } else {
        cell(S_BOLD, "pnp", 4);
        cellf(S_DIM, -1, "%s   %s", PNP_VERSION, TAGLINE);
        endl();
    }
    if (title) {
        cell(S_BOLD, title, -1);
        endl();
    }
}

static void cylinder_line(void)
{
    cell(NULL, "Code cylinder: ", 15);
    if (cyl && dest[cyl].stranger)
        cellf(c_red(), -1, "NOT the %s drive pnp wrote keys to before (another drive with its name?): %s",
              dest[cyl].name, dest[cyl].path); /* the warning first: a long path would push it off the screen */
    else if (cyl)
        cellp(c_green(), dest[cyl].path, -1);
    else if (ndest > 1)
        cell(c_yellow(), "none chosen: keys go beside the files (press c to choose a drive)", -1);
    else
        cell(c_yellow(), "no drive found: plug in your key drive, or press c to choose a folder", -1);
    endl();
}

/* what the highlighted file is, and what Enter will do with it */
static void detail(const struct entry *e)
{
    if (!e) {
        endl(), endl();
        return;
    }
    if (e->dir) {
        cell(S_DIM, "Enter: open this folder.", -1);
        endl(), endl();
    } else if (e->h.kind == H_CT) {
        struct match m;
        char out[300], more[64] = "";
        int nok = find_key_n(e->h.id, &m, 0);
        out_name(e->name, out, sizeof out);
        cellf(NULL, -1, "Encrypted. Enter: decrypt to %s%s", out, e->h.version == 3 ? "  (d: make a decoy key)" : "");
        endl();
        if (nok > 1)
            snprintf(more, sizeof more, "  (+%d more: choose on the decrypt screen)", nok - 1);
        if (m.whole >= 0) {
            cellf(c_green(), -1, "Key: %s%s%s", keys[m.whole].path, m.prot ? "  (locked: passphrase needed)" : "", more);
        } else if (m.count && m.found == m.count) {
            cellf(c_green(), -1, "Key: all %d shares found%s%s", m.count, m.prot ? "  (locked: passphrase needed)" : "",
                  more);
        } else if (m.count) {
            cellf(c_red(), -1, "Key: only %d of %d shares found: plug in the drive with the rest, then r", m.found,
                  m.count);
        } else {
            cell(c_red(), "Key: not found here or on any drive: plug in your code cylinder, then r", -1);
        }
        endl();
    } else if (ends_with(e->name, ".pnp.seal") || ends_with(e->name, ".pnp.sig") || ends_with(e->name, ".pnp-signed")) {
        cell(NULL, ends_with(e->name, ".pnp.seal") ? "A seal. Enter: check it (who made it, and that the file is unchanged)"
                                                   : "A group signature. Enter: check it", -1);
        endl(), endl();
    } else if (ends_with(e->name, ".pnp-kill")) {
        cell(c_red(), "A kill notice: someone reports keys compromised. Enter: add your signature", -1);
        endl(), endl();
    } else if (ends_with(e->name, ".pnp") && e->h.kind == H_NONE && !e->dir) {
        cell(NULL, "A group message (or not a pnp file). Enter: receive it with your groups' keys", -1);
        endl();
        cell(S_DIM, "s: seal, sign or send a file  p: pairs and groups", -1);
        endl();
    } else if (e->h.rkind) {
        static const char *const what[] = {
            "", "A remote package (computational). Enter: decrypt it with your private bundle",
            "Someone's public identity (computational). Enter: its fingerprint, or trust it",
            "Your private identity: keep it to yourself. Enter: its fingerprint",
            "A key bundle (public). Enter: its details", "A key bundle (private): keep it. Enter: its details",
            "A remote signature of a file (computational). Enter: check it",
            "A signed message (computational). Enter: check it and read it",
            "A public identity as text (computational). Enter: its fingerprint, or trust it",
            "A drop bundle: anyone can send its owner files with it. Enter: its details",
            "A drop bundle (private): keep it, it opens what's sent. Enter: its details",
            "An identity upgrade statement (v1 to v2). Enter: trust the v2 identity (checked by the v1 key you trust)"};
        cell(NULL, what[e->h.rkind], -1);
        endl();
        cell(S_DIM, "R: PNP Remote (send, sign, share your identity)", -1);
        endl();
    } else if (e->h.kind == H_KEY || e->h.kind == H_SHARE) {
        cell(c_yellow(), "A pnp key. It belongs on your code cylinder, apart from its .pnp file.", -1);
        endl(), endl();
    } else if (is_plain(e)) {
        cellf(NULL, -1, "Enter: encrypt. Writes %s.pnp here", e->name);
        endl();
        if (cyl) {
            char k[PATH_MAX + 300];
            snprintf(k, sizeof k, "%s/%s.pnp.key", dest[cyl].path, e->name);
            cell(c_green(), "and its key to ", 15);
            cellp(c_green(), k, -1);
        }
        else
            cellf(c_yellow(), -1, "and its key beside it (%s.pnp.key): choose a code cylinder with c", e->name);
        endl();
    } else {
        cell(S_DIM, "Not a regular file: pnp can't encrypt it.", -1);
        endl(), endl();
    }
}

static void draw_browser(void)
{
    char here[PATH_MAX];
    begin_screen();
    header(NULL);
    cell(NULL, "Folder:        ", 15);
    cellp(S_BOLD, getcwd(here, sizeof here) ? here : "?", -1);
    endl();
    cylinder_line();
    rule();
    int footer = 6; /* rule, 2 detail lines, rule, status, help */
    int list = rows - row - footer;
    if (list < 1)
        list = 1;
    if (cur < top)
        top = cur;
    if (cur >= top + list)
        top = cur - list + 1;
    int nsel = 0;
    for (int i = 0; i < nents; i++)
        nsel += ents[i].sel;
    int namew = cols - 4 - 34;
    if (namew < 12)
        namew = 12;
    for (int i = top; i < top + list; i++) {
        if (i >= nents) {
            endl();
            continue;
        }
        const struct entry *e = &ents[i];
        const char *rev = i == cur ? S_REV : NULL;
        char name[300], info[160], size[32];
        snprintf(name, sizeof name, "%s%s", e->name, e->dir ? "/" : "");
        cell(rev, e->sel ? "[x] " : e->dir ? "    " : "[ ] ", 4);
        cell(rev ? S_REV S_BOLD : e->dir ? S_BOLD : NULL, name, namew);
        const char *style = S_DIM;
        human(e->size, size, sizeof size);
        if (e->dir) {
            snprintf(info, sizeof info, "folder");
        } else if (e->h.kind == H_CT) {
            struct match m;
            find_key(e->h.id, &m);
            style = match_ok(&m) ? c_green() : c_red();
            snprintf(info, sizeof info, "encrypted, %s", match_ok(&m) ? (m.prot ? "key found, locked" : "key found")
                                                         : m.count ? "shares missing" : "no key found");
        } else if (e->h.kind == H_KEY) {
            style = c_yellow();
            snprintf(info, sizeof info, "%s", e->h.prot ? "key (locked)" : "key");
        } else if (e->h.kind == H_SHARE) {
            style = c_yellow();
            snprintf(info, sizeof info, "key share %d of %d", e->h.num, e->h.count);
        } else if (e->h.rkind) {
            static const char *const rk[] = {"", "remote package (computational)", "identity (public)",
                                             "identity (private)", "key bundle (public)", "key bundle (private)",
                                             "remote signature", "signed message (text)", "identity (public, text)",
                                             "drop bundle (public)", "drop bundle (private)", "identity upgrade"};
            style = e->h.rkind == R_PKG ? c_cyan() : c_yellow();
            if (e->h.version)
                snprintf(info, sizeof info, "%s, v%d", rk[e->h.rkind], e->h.version);
            else
                snprintf(info, sizeof info, "%s", rk[e->h.rkind]);
        } else {
            snprintf(info, sizeof info, "%s", size);
        }
        cell(rev ? S_REV : NULL, " ", 1);
        if (rev)
            cell(S_REV, info, -1);
        else
            cell(style, info, -1);
        endl();
    }
    rule();
    detail(nents ? &ents[cur] : NULL);
    rule();
    if (status[0])
        cell(status_style, status, -1);
    else if (nsel)
        cellf(S_BOLD, -1, "%d selected: Enter to continue, Esc to clear", nsel);
    endl();
    cell(S_DIM, "Space select  Enter go  Bksp up  c code cylinder  s seal/sign/send  p pairs & groups  R remote  "
                "d decoy  r rescan  q quit", -1);
    end_screen();
}

/* ---- typing a folder name */

static int input_line_t(const char *title, const char *prompt, const char *hint, char *buf, size_t len)
{
    size_t n = strlen(buf);
    for (;;) {
        begin_screen();
        header(title);
        endl();
        cell(NULL, prompt, -1);
        endl();
        cellf(S_BOLD, -1, "> %s_", buf);
        endl();
        endl();
        cell(S_DIM, hint, -1);
        end_screen();
        int k = read_key();
        if (pnp_stop || k == K_QUIT || k == K_ESC)
            return 0;
        if (k == K_ENTER)
            return n > 0;
        if (k == K_BKSP && n > 0)
            buf[--n] = 0;
        else if (k >= 32 && k < 127 && n + 1 < len)
            buf[n++] = (char)k, buf[n] = 0;
    }
}

static int input_line(const char *prompt, char *buf, size_t len)
{
    return input_line_t("Choose a folder for keys", prompt,
                        "Type a path (~ for your home folder), Enter to use it, Esc to cancel.", buf, len);
}

static void add_folder(void)
{
    char in[PATH_MAX] = "", path[PATH_MAX], *real;
    if (!input_line("Folder to keep keys in (your key drive, or a folder on it):", in, sizeof in))
        return;
    const char *home = getenv("HOME");
    if (in[0] == '~' && home)
        snprintf(path, sizeof path, "%s%s", home, in + 1);
    else
        snprintf(path, sizeof path, "%s", in);
    struct stat st;
    if (stat(path, &st) < 0 || !S_ISDIR(st.st_mode) || !(real = realpath(path, NULL))) {
        set_status(c_red(), "%s isn't a folder", path);
        return;
    }
    const char *base = strrchr(real, '/');
    add_dest(real, base && base[1] ? base + 1 : real, 1);
    for (int i = 1; i < ndest; i++)
        if (strcmp(dest[i].path, real) == 0)
            cyl = i;
    snprintf(cyl_path, sizeof cyl_path, "%s", real);
    free(real);
    scan_keys();
    set_status(c_green(), "Keys will go to %s", dest[cyl].name);
}

/* ---- choosing the code cylinder */

static void choose_cylinder(void)
{
    int sel = cyl;
    for (;;) {
        begin_screen();
        header("Code cylinder: where keys are written, and looked for");
        rule();
        for (int i = 0; i <= ndest; i++) {
            const char *rev = i == sel ? S_REV : NULL;
            char b[PATH_MAX + 64];
            if (i == ndest) {
                cell(rev, "  Another folder...", -1);
            } else {
                int nk = 0;
                for (int k = 0; i && k < nkeys; k++)
                    nk += strncmp(keys[k].path, dest[i].path, strlen(dest[i].path)) == 0;
                const char *ro = i && access(dest[i].path, W_OK) ? "  [read-only]" : "";
                cell(rev, i == cyl ? "* " : "  ", 2);
                if (i)
                    cellp(rev, dest[i].path, cols - 2 - (int)strlen(ro));
                else
                    cell(rev, dest_label(0, b, sizeof b), -1);
                cell(rev, ro, -1);
                if (i) {
                    endl();
                    cellf(S_DIM, -1, "    %d pnp key file%s here", nk, nk == 1 ? "" : "s");
                }
            }
            endl();
        }
        rule();
        if (ndest == 1)
            cell(c_yellow(), "No drive found in /media or /run/media. Plug in your key drive, then press r.", -1);
        endl();
        cell(S_DIM, "Up/Down move  Enter choose  r rescan  Esc back", -1);
        end_screen();
        int k = read_key();
        if (pnp_stop || k == K_QUIT || k == K_ESC || k == 'q')
            return;
        if (k == K_UP || k == 'k')
            sel = sel > 0 ? sel - 1 : 0;
        else if (k == K_DOWN || k == 'j')
            sel = sel < ndest ? sel + 1 : ndest;
        else if (k == 'r')
            scan_dests(), scan_keys();
        else if (k == K_ENTER) {
            if (sel == ndest) {
                add_folder();
            } else {
                cyl = sel;
                snprintf(cyl_path, sizeof cyl_path, "%s", sel ? dest[sel].path : "");
                set_status(sel ? c_green() : c_yellow(), "Keys will go %s%s", sel ? "to " : "beside the files",
                           sel ? dest[sel].name : "");
            }
            return;
        }
    }
}

/* ---------------------------------------------------------------- running */

/* shows prompt (on the normal screen, where pnp's own messages and passphrase prompts go) and waits for Enter */
static int wait_enter(const char *prompt)
{
    char c;
    printf("%s", prompt);
    fflush(stdout);
    for (;;) {
        ssize_t r = read(STDIN_FILENO, &c, 1);
        if (r < 0 && errno == EINTR && !pnp_stop)
            continue;
        if (r <= 0 || pnp_stop)
            return -1;
        if (c == '\n')
            return 0;
    }
}

static int is_selected(const struct entry *e, int nsel, int i) { return nsel ? e->sel : i == cur; }

/* ---------------------------------------------------------------- encrypting */

static const uint32_t MEMS[] = {256, 1024, 4096, 16384, 51200};
#define NMEMS 5

/* container sizes offered (--size): 0 = automatic */
static const uint64_t SIZES[] = {0, 1ull << 20, 4ull << 20, 16ull << 20, 64ull << 20, 256ull << 20, 1ull << 30,
                                 4ull << 30, 16ull << 30, 64ull << 30};
#define NSIZES 10

static struct {
    int key_dest; /* -1: the code cylinder */
    int shares;   /* 0: one key file */
    int share_dest[MAX_SHARES];
    int lock, gen, words, mem, force;
    int fmt2, size, padded; /* --format 2; --size (an index into SIZES); --key-form padded */
} ep = {-1, 0, {0}, 0, 1, 7, 1, 0, 0, 0, 0};

/* generated passphrases: the CLI's range (--gen-passphrase); each word is log2(7776) = 12.9 bits, so 10 words
 * match a 128-bit key and 20 the 256-bit ChaCha20 key the lock ends in (more would add nothing) */
#define WORDS_MIN 5
#define WORDS_MAX 20

enum { R_KEYDEST, R_SHARES, R_SHAREDEST, R_LOCK, R_PASS, R_WORDS, R_MEM, R_FORMAT, R_SIZE, R_KEYFORM, R_HIDE, R_HIDDEN,
       R_INNOCENT, R_PLACE, R_CHECK, R_KEYCH, R_OUT, R_FORCE, R_GO, R_BACK };

/* --hide on the encrypt screen (one file at a time): the hidden files and where each one's key goes */
static struct {
    int n;
    char path[MAX_HIDE][256];
    char key[MAX_HIDE][PATH_MAX];
} hid;

/* --decoy: the encrypt screen in decoy mode (d on a container), making a key for dc.ct instead of encrypting */
static struct {
    int on;
    char ct[256], innocent[256];
    int at_set;
    uint64_t at;
    int ncand;                    /* the container's whole, unlocked keys found: to check the decoy against */
    char cand[MAX_CAND][PATH_MAX];
    int check[MAX_CAND];
} dc;

static int menu(const char *title, const char *intro, const char *const *items, int n);
static int menu_at(const char *title, const char *intro, const char *const *items, int n, int *pos_io);

/* a plain file in this folder, chosen from a menu (not one of the names in skip): malloc'd, or NULL */
static char *pick_plain(const char *title, const char *intro, const char *const *skip, int nskip)
{
    const char *items[64];
    int n = 0;
    for (int i = 0; i < nents && n < 64; i++) {
        int skipped = !is_plain(&ents[i]);
        for (int k = 0; k < nskip && !skipped; k++)
            skipped = !strcmp(ents[i].name, skip[k]);
        if (!skipped)
            items[n++] = ents[i].name;
    }
    if (!n) {
        set_status(c_yellow(), "No other file in this folder to choose");
        return NULL;
    }
    int c = menu(title, intro, items, n);
    return c < 0 ? NULL : strdup(items[c]);
}

/* adds a hidden file for cover: the file, the drive its key goes to, and the key's name there */
static void add_hidden(const char *cover)
{
    if (hid.n == MAX_HIDE) {
        set_status(c_yellow(), "At most %d hidden files in one container", MAX_HIDE);
        return;
    }
    if (ndest < 2) {
        set_status(c_yellow(), "A hidden file's key goes to a drive or folder of its own: plug one in, or add a folder "
                               "with c first");
        return;
    }
    const char *skip[MAX_HIDE + 1] = {cover};
    for (int i = 0; i < hid.n; i++)
        skip[1 + i] = hid.path[i];
    char *f = pick_plain("Hide which file?", "It goes into the same container, at its own random place, with its own "
                         "key", skip, 1 + hid.n);
    if (!f)
        return;
    const char *items[MAX_DEST] = {0};
    char labels[MAX_DEST][PATH_MAX + 64];
    for (int i = 1; i < ndest; i++)
        items[i - 1] = dest_label(i, labels[i - 1], sizeof labels[i - 1]);
    int d = cyl == 1 && ndest > 2 ? 1 : 0; /* not the code cylinder, where the file's own key goes */
    d = menu_at("Its key goes to", "Keep hidden keys apart from the file's own key (a second, more secret cylinder)",
                items, ndest - 1, &d);
    char name[256];
    snprintf(name, sizeof name, "%s.key", f);
    if (d >= 0 && input_line_t("The hidden key's name", "File name for the key on that drive:",
                               "Nothing in the key says what it opens: the name is all you'll have. Enter to use it, "
                               "Esc to cancel.", name, sizeof name) &&
        !strchr(name, '/')) {
        snprintf(hid.path[hid.n], sizeof hid.path[hid.n], "%s", f);
        snprintf(hid.key[hid.n], sizeof hid.key[hid.n], "%s/%s", dest[d + 1].path, name);
        hid.n++;
    }
    free(f);
}

/* the decoy's checks: the container's whole, unlocked keys found here and on the drives */
static void decoy_candidates(const uint8_t id[ID_LEN])
{
    dc.ncand = 0;
    for (int i = 0; i < nkeys && dc.ncand < MAX_CAND; i++) {
        if (keys[i].h.kind != H_KEY || keys[i].h.prot || memcmp(keys[i].h.id, id, ID_LEN) != 0)
            continue;
        snprintf(dc.cand[dc.ncand], sizeof dc.cand[dc.ncand], "%s", keys[i].path);
        dc.check[dc.ncand++] = 0;
    }
}

static int run_encrypt(int nsel);

static void encrypt_screen(int nsel)
{
    int kd = ep.key_dest < 0 || ep.key_dest >= ndest ? cyl : ep.key_dest, sel = 0, keep = -1;
    for (int i = 0; i < MAX_SHARES; i++)
        if (ep.share_dest[i] >= ndest)
            ep.share_dest[i] = 0;
    hid.n = 0; /* hidden files are chosen afresh each time */
    for (;;) {
        int nfiles = 0, conflicts = 0;
        const char *cover = NULL;
        for (int i = 0; i < nents && !dc.on; i++) {
            if (!is_selected(&ents[i], nsel, i))
                continue;
            nfiles++;
            cover = ents[i].name;
            char p[PATH_MAX];
            snprintf(p, sizeof p, "%s.pnp", ents[i].name);
            conflicts += access(p, F_OK) == 0;
        }
        if (nfiles != 1 || ep.fmt2)
            hid.n = 0;
        if (dc.on) { /* the decoy key's names: as a key for the container, in the folder chosen */
            nfiles = 1;
            for (int s = 0; s < (ep.shares ? ep.shares : 1); s++) {
                int d = ep.shares ? ep.share_dest[s] : kd;
                char p[PATH_MAX + 300], num[16] = "";
                if (ep.shares)
                    snprintf(num, sizeof num, ".%d", s + 1);
                snprintf(p, sizeof p, "%s/%s.key%s", d ? dest[d].path : ".", dc.ct, num);
                conflicts += access(p, F_OK) == 0;
            }
        }
        for (int h = 0; h < hid.n; h++)
            for (int s = 0; s < (ep.shares ? ep.shares : 1); s++) {
                char p[PATH_MAX + 16];
                snprintf(p, sizeof p, ep.shares ? "%s.%d" : "%s", hid.key[h], s + 1);
                conflicts += access(p, F_OK) == 0;
            }
        /* the rows: what can be changed, then the buttons */
        int rt[16 + MAX_SHARES + MAX_HIDE + MAX_CAND], ri[16 + MAX_SHARES + MAX_HIDE + MAX_CAND], nr = 0;
        if (dc.on) {
            rt[nr] = R_INNOCENT, ri[nr++] = 0;
            rt[nr] = R_PLACE, ri[nr++] = 0;
            for (int c = 0; c < dc.ncand; c++)
                rt[nr] = R_CHECK, ri[nr++] = c;
        }
        if (!ep.shares)
            rt[nr] = R_KEYDEST, ri[nr++] = 0;
        rt[nr] = R_SHARES, ri[nr++] = 0;
        for (int s = 0; s < ep.shares; s++)
            rt[nr] = R_SHAREDEST, ri[nr++] = s;
        rt[nr] = R_LOCK, ri[nr++] = 0;
        if (ep.lock) {
            rt[nr] = R_PASS, ri[nr++] = 0;
            if (ep.gen)
                rt[nr] = R_WORDS, ri[nr++] = 0;
            rt[nr] = R_MEM, ri[nr++] = 0;
        }
        if (!dc.on)
            rt[nr] = R_FORMAT, ri[nr++] = 0;
        if (!ep.fmt2 || dc.on) {
            if (!dc.on)
                rt[nr] = R_SIZE, ri[nr++] = 0;
            rt[nr] = R_KEYFORM, ri[nr++] = 0;
        }
        if (nfiles == 1 && !ep.fmt2 && !dc.on) {
            rt[nr] = R_HIDE, ri[nr++] = 0;
            for (int h = 0; h < hid.n; h++)
                rt[nr] = R_HIDDEN, ri[nr++] = h;
        }
        if (conflicts || ep.force)
            rt[nr] = R_FORCE, ri[nr++] = 0;
        rt[nr] = R_GO, ri[nr++] = 0;
        rt[nr] = R_BACK, ri[nr++] = 0;
        for (int r = 0; keep >= 0 && r < nr; r++) /* rows came or went: stay on the one just changed */
            if (rt[r] == keep)
                sel = r;
        keep = -1;
        if (sel >= nr)
            sel = nr - 2;

        long avail = pnp_mem_available_mib();
        char title[64], b[PATH_MAX + 64];
        if (dc.on)
            snprintf(title, sizeof title, "Decoy key for %.40s", dc.ct);
        else
            snprintf(title, sizeof title, "Encrypt %d file%s", nfiles, nfiles == 1 ? "" : "s");
        begin_screen();
        header(title);
        rule();
        for (int r = 0; r < nr; r++) {
            const char *rev = r == sel ? S_REV : NULL;
            switch (rt[r]) {
            case R_KEYDEST:
                cell(NULL, "  Key goes to         ", 22);
                cell(rev, "< ", 2);
                cellp(rev, dest_label(kd, b, sizeof b), cols - col - 2);
                cell(rev, " >", 2);
                break;
            case R_SHARES:
                cell(NULL, "  Split the key       ", 22);
                if (ep.shares)
                    cellf(rev, -1, "< into %d shares, all needed to decrypt >", ep.shares);
                else
                    cell(rev, "< no: one key file >", -1);
                break;
            case R_SHAREDEST:
                cellf(NULL, 22, "    Share %d goes to", ri[r] + 1);
                cell(rev, "< ", 2);
                cellp(rev, dest_label(ep.share_dest[ri[r]], b, sizeof b), cols - col - 2);
                cell(rev, " >", 2);
                break;
            case R_LOCK:
                cell(NULL, "  Passphrase lock     ", 22);
                cell(rev, ep.lock ? "< on: the key also needs a passphrase >" : "< off >", -1);
                break;
            case R_PASS:
                cell(NULL, "    Passphrase        ", 22);
                cell(rev, ep.gen ? "< generate one for me >" : "< I'll type my own >", -1);
                break;
            case R_WORDS:
                cell(NULL, "    Words             ", 22);
                cellf(rev, -1, "< %d: about %d bits%s >", ep.words, ep.words * 1292 / 100,
                      ep.words == WORDS_MAX ? ", as strong as the key it locks" : "");
                break;
            case R_MEM:
                cell(NULL, "    Memory per guess  ", 22);
                if (avail >= 0 && (long)MEMS[ep.mem] + 16 > avail)
                    cellf(rev ? rev : c_red(), -1, "< %u MiB: more than the %ld MiB free now >", MEMS[ep.mem], avail);
                else
                    cellf(rev, -1, "< %u MiB >", MEMS[ep.mem]);
                break;
            case R_FORMAT:
                cell(NULL, "  Format              ", 22);
                cell(rev, ep.fmt2 ? "< 2: as long as the file (doesn't hide its length) >"
                                  : "< 3: a container that hides the file's length >", -1);
                break;
            case R_SIZE:
                cell(NULL, "    Container size    ", 22);
                if (!SIZES[ep.size])
                    cell(rev, "< automatic: next power of two, at least 1 MiB >", -1);
                else if (SIZES[ep.size] >= 1ull << 30)
                    cellf(rev, -1, "< %llu GiB >", (unsigned long long)(SIZES[ep.size] >> 30));
                else
                    cellf(rev, -1, "< %llu MiB >", (unsigned long long)(SIZES[ep.size] >> 20));
                break;
            case R_KEYFORM:
                cell(NULL, dc.on ? "  Key form            " : "    Key form          ", 22);
                cell(rev, ep.padded ? "< padded: as long as the container >" : "< short: as long as the file >", -1);
                break;
            case R_HIDE:
                cell(NULL, "  Hidden files        ", 22);
                if (hid.n)
                    cellf(rev, -1, "< %d: Enter adds another >", hid.n);
                else
                    cell(rev, "< none: Enter hides another file in the same container >", -1);
                break;
            case R_HIDDEN:
                cell(NULL, "    Hidden            ", 22);
                cellf(rev, cols - col - 22, "%s -> key %s", hid.path[ri[r]], hid.key[ri[r]]);
                cell(S_DIM, "  (Enter: remove)", -1);
                break;
            case R_INNOCENT:
                cell(NULL, "  Opens to            ", 22);
                cellf(rev, -1, "< %s >", dc.innocent);
                break;
            case R_PLACE:
                cell(NULL, "  Where               ", 22);
                if (dc.at_set)
                    cellf(rev, -1, "< at offset %llu (Enter: change) >", (unsigned long long)dc.at);
                else
                    cell(rev, "< anywhere: a random place, like a real file's >", -1);
                break;
            case R_CHECK:
                cell(NULL, "  Already shown?      ", 22);
                cellf(rev, 10, "< %s >", dc.check[ri[r]] ? "yes" : "no");
                cellp(NULL, dc.cand[ri[r]], -1);
                break;
            case R_FORCE:
                cell(NULL, "  Replace existing    ", 22);
                cell(rev ? rev : c_yellow(), ep.force ? "< yes: replace files that are there >" : "< no >", -1);
                break;
            case R_GO:
                endl();
                cell(rev ? S_REV S_BOLD : S_BOLD, dc.on ? "  [ Make the decoy key ]  " : "  [ Encrypt ]  ",
                     dc.on ? 26 : 15);
                break;
            case R_BACK:
                cell(rev, "  [ Back ]  ", 12);
                break;
            }
            endl();
        }
        rule();
        /* what will be written, file by file, as far as there's room */
        cell(S_BOLD, "Will write:", -1);
        endl();
        int same = 0;
        for (int s = 1; s < ep.shares; s++)
            same += ep.share_dest[s] == ep.share_dest[0];
        for (int i = 0; i < nents && row < rows - 4; i++) {
            if (dc.on ? i > 0 : !is_selected(&ents[i], nsel, i))
                continue;
            char p[PATH_MAX];
            snprintf(p, sizeof p, "%s.pnp", ents[i].name);
            if (dc.on) { /* a decoy writes only its key (or shares), named as a key for the container */
                snprintf(p, sizeof p, "%s", dc.ct);
                cellf(NULL, -1, "  a key for %s that opens part of it to %s:", dc.ct, dc.innocent);
                endl();
            } else {
                int ex = access(p, F_OK) == 0 && !ep.force;
                cellf(ex ? c_red() : NULL, -1, "  %s%s", p, ex ? "   (exists: won't be replaced)" : "   (here)");
                endl();
            }
            for (int s = 0; s < (ep.shares ? ep.shares : 1) && row < rows - 4; s++) {
                int d = ep.shares ? ep.share_dest[s] : kd;
                char num[16] = "";
                if (ep.shares)
                    snprintf(num, sizeof num, ".%d", s + 1);
                if (d)
                    snprintf(b, sizeof b, "%s/%s.key%s", dest[d].path, p, num);
                else
                    snprintf(b, sizeof b, "%s.key%s", p, num);
                int ex = access(b, F_OK) == 0 && !ep.force;
                const char *note = ex ? "   (exists: won't be replaced)" : d ? "" : "   (beside the .pnp file)";
                const char *st = ex ? c_red() : d ? c_green() : c_yellow();
                cell(NULL, "    ", 4);
                cellp(st, b, cols - 4 - (int)strlen(note));
                cell(st, note, -1);
                endl();
            }
            for (int h = 0; h < hid.n && row < rows - 4; h++) {
                cellf(NULL, -1, "  hidden %s, its key:", hid.path[h]);
                endl();
                for (int s = 0; s < (ep.shares ? ep.shares : 1) && row < rows - 4; s++) {
                    snprintf(b, sizeof b, ep.shares ? "%s.%d" : "%s", hid.key[h], s + 1);
                    int ex = access(b, F_OK) == 0 && !ep.force;
                    cell(NULL, "    ", 4);
                    cellp(ex ? c_red() : c_green(), b, cols - 34);
                    cell(ex ? c_red() : NULL, ex ? "   (exists: won't be replaced)" : "", -1);
                    endl();
                }
            }
        }
        while (row < rows - 2)
            endl();
        if (dc.on)
            cell(c_yellow(), "Never keep a decoy with the real key of the bytes it covers (docs/hidden.md).", -1);
        else if (hid.n)
            cell(c_yellow(), "Keep the hidden keys apart from the file's own key.", -1);
        else if ((!ep.shares && kd == 0) || (ep.shares && same == ep.shares - 1 && ep.share_dest[0] == 0))
            cell(c_yellow(), "The key stays beside the .pnp file: move it to your code cylinder afterwards.", -1);
        else if (ep.shares && same == ep.shares - 1)
            cell(c_yellow(), "Every share goes to the same place: put each on a different drive to gain anything.", -1);
        endl();
        cell(S_DIM, "Up/Down choose  Left/Right change  Enter confirm  Esc back", -1);
        end_screen();

        int k = read_key(), dir = 0;
        if (pnp_stop || k == K_QUIT || k == K_ESC || k == 'q')
            return;
        if (k == K_UP || k == 'k')
            sel = sel > 0 ? sel - 1 : 0;
        else if (k == K_DOWN || k == 'j' || k == '\t')
            sel = sel < nr - 1 ? sel + 1 : nr - 1;
        else if (k == K_LEFT || k == 'h')
            dir = -1;
        else if (k == K_RIGHT || k == 'l' || k == ' ')
            dir = 1;
        else if (k == K_ENTER) {
            if (rt[sel] == R_BACK)
                return;
            if (rt[sel] == R_GO) {
                ep.key_dest = kd;
                if (run_encrypt(nsel) < 0)
                    return;
                return;
            }
            if (rt[sel] == R_HIDE) {
                add_hidden(cover);
                keep = R_HIDE;
                continue;
            }
            if (rt[sel] == R_HIDDEN) {
                for (int h = ri[sel]; h + 1 < hid.n; h++) {
                    memcpy(hid.path[h], hid.path[h + 1], sizeof hid.path[h]);
                    memcpy(hid.key[h], hid.key[h + 1], sizeof hid.key[h]);
                }
                hid.n--;
                keep = R_HIDE;
                continue;
            }
            dir = 1;
        }
        if (dir) {
            keep = rt[sel];
            switch (rt[sel]) {
            case R_KEYDEST: kd = (kd + dir + ndest) % ndest, ep.key_dest = kd; break;
            case R_SHARES:
                ep.shares = ep.shares + dir == 1 ? (dir > 0 ? 2 : 0) : ep.shares + dir;
                if (ep.shares < 0)
                    ep.shares = MAX_SHARES;
                if (ep.shares > MAX_SHARES)
                    ep.shares = 0;
                /* new shares: spread over the drives, starting with the cylinder */
                for (int s = 0; s < ep.shares; s++)
                    if (!ep.share_dest[s] && ndest > 1)
                        ep.share_dest[s] = 1 + (cyl ? cyl - 1 + s : s) % (ndest - 1);
                break;
            case R_SHAREDEST: {
                int *d = &ep.share_dest[ri[sel]];
                *d = (*d + dir + ndest) % ndest;
                break;
            }
            case R_LOCK: ep.lock = !ep.lock; break;
            case R_PASS: ep.gen = !ep.gen; break;
            case R_WORDS:
                ep.words += dir;
                if (ep.words < WORDS_MIN)
                    ep.words = WORDS_MAX;
                if (ep.words > WORDS_MAX)
                    ep.words = WORDS_MIN;
                break;
            case R_MEM: ep.mem = (ep.mem + dir + NMEMS) % NMEMS; break;
            case R_FORMAT: ep.fmt2 = !ep.fmt2; break;
            case R_SIZE: ep.size = (ep.size + dir + NSIZES) % NSIZES; break;
            case R_KEYFORM: ep.padded = !ep.padded; break;
            case R_FORCE: ep.force = !ep.force; break;
            case R_HIDE: add_hidden(cover); break;
            case R_INNOCENT: {
                const char *skip[1] = {dc.ct};
                char *f = pick_plain("Opens to which file?", "An innocent file, as long as the part of the container "
                                     "the decoy explains", skip, 1);
                if (f)
                    snprintf(dc.innocent, sizeof dc.innocent, "%s", f);
                free(f);
                break;
            }
            case R_PLACE: {
                char num[32] = "";
                if (dc.at_set && dir > 0)
                    snprintf(num, sizeof num, "%llu", (unsigned long long)dc.at);
                if (dc.at_set && dir < 0) {
                    dc.at_set = 0;
                } else if (input_line_t("Where the decoy goes", "Offset in the container (bytes):",
                                        "pnp --verify -k KEY shows where a key's range is. Enter to use it, Esc for "
                                        "anywhere.", num, sizeof num) &&
                           strspn(num, "0123456789") == strlen(num)) {
                    dc.at = strtoull(num, NULL, 10), dc.at_set = 1;
                } else {
                    dc.at_set = 0;
                }
                break;
            }
            case R_CHECK: dc.check[ri[sel]] = !dc.check[ri[sel]]; break;
            }
        }
    }
}

/* -1 if the terminal went away or a signal came */
static int run_encrypt(int nsel)
{
    char *passbuf = pnp_secure_buf(0), err[512]; /* locked and wiped (main.c) */
    int ok = 0, failed = 0, ret = 0;
    term_leave();
    printf("pnp: encrypting\n\n");
    if (ep.lock) {
        if (ep.gen) {
            if (pnp_make_passphrase(ep.words, passbuf, PNP_PASS_MAX, 0) < 0)
                goto done;
            printf("\nYour passphrase (%d words from the EFF list, about %d bits):\n\n    %s\n\n"
                   "Write it down now and keep it apart from the key: without it the files can't be decrypted.\n",
                   ep.words, ep.words * 1292 / 100, passbuf);
            if (wait_enter("Press Enter once it's written down.") < 0) {
                ret = -1;
                goto done;
            }
            printf("\033[2J\033[H"); /* off the screen once written down */
        } else {
            long n = pnp_read_passphrase(NULL, 1, passbuf, PNP_PASS_MAX, err, sizeof err);
            if (n < 0) {
                printf("pnp: %s\n", err);
                goto done;
            }
        }
        pnp_preset_passphrase(passbuf, strlen(passbuf));
        explicit_bzero(passbuf, PNP_PASS_MAX);
    }
    struct protect_opts po = {ep.lock, MEMS[ep.mem], NULL};
    struct hide_opts ho = {hid.n, {0}, {0}};
    for (int h = 0; h < hid.n; h++)
        ho.path[h] = hid.path[h], ho.key_out[h] = hid.key[h];
    struct format_opts fo = {ep.fmt2 ? 2 : 3, ep.fmt2 ? 0 : SIZES[ep.size], !ep.fmt2 && ep.padded, &ho};
    if (dc.on) {
        char *outs[MAX_SHARES] = {0}, *checks[MAX_CAND] = {0};
        int nouts = 0, nc = 0;
        for (int s = 0; s < (ep.shares ? ep.shares : 1); s++) {
            int d = ep.shares ? ep.share_dest[s] : ep.key_dest;
            outs[nouts++] = d > 0 ? dest[d].path : ".";
        }
        for (int c = 0; c < dc.ncand; c++)
            if (dc.check[c])
                checks[nc++] = dc.cand[c];
        struct decoy_opts dopt = {dc.at_set, dc.at, checks, nc};
        printf("--- a decoy key for %s\n", dc.ct);
        fflush(stdout);
        int r = pnp_decoy(dc.ct, dc.innocent, &dopt, outs, ep.shares ? nouts : 1, ep.shares, ep.force, 0, &po,
                          ep.padded);
        if (r == 0)
            for (int s = 0; s < (ep.shares ? ep.shares : 1); s++)
                remember_drive(ep.shares ? ep.share_dest[s] : ep.key_dest);
        set_status(r ? c_red() : c_green(), r ? "No decoy key made (see the messages)" : "Decoy key made");
        goto done;
    }
    for (int i = 0; i < nents && !pnp_stop; i++) {
        if (!is_selected(&ents[i], nsel, i))
            continue;
        char *outs[MAX_SHARES];
        int nouts = 0;
        if (ep.shares) {
            for (int s = 0; s < ep.shares; s++)
                outs[nouts++] = dest[ep.share_dest[s]].path;
        } else if (ep.key_dest > 0) {
            outs[nouts++] = dest[ep.key_dest].path;
        }
        char shown[256];
        snprintf(shown, sizeof shown, "%s", ents[i].name);
        pnp_clean(shown);
        printf("--- %s\n", shown);
        fflush(stdout);
        if (pnp_encrypt(ents[i].name, NULL, outs, nouts, ep.shares, ep.force, 0, &po, &fo) == 0) {
            ok++;
            /* the drives keys went to are remembered, so a different drive with the same name is noticed */
            for (int s = 0; s < ep.shares; s++)
                remember_drive(ep.share_dest[s]);
            if (!ep.shares)
                remember_drive(ep.key_dest);
        } else {
            failed++;
        }
    }
    printf("\n%d encrypted%s", ok, failed ? "" : ".");
    if (failed)
        printf(", %d failed (see above).", failed);
    printf("\n");
    set_status(failed ? c_red() : c_green(), "%d file%s encrypted%s", ok, ok == 1 ? "" : "s",
               failed ? ", some failed" : "");
done:
    explicit_bzero(passbuf, PNP_PASS_MAX);
    pnp_clear_passphrase();
    if (!ret && !pnp_stop && wait_enter("\nPress Enter to go back to the files.") < 0)
        ret = -1;
    if (pnp_stop)
        ret = -1;
    term_enter();
    return ret;
}

/* ---------------------------------------------------------------- decrypting */

static int run_decrypt(int nsel, int force, int any_prot);

static char dout[256]; /* the decrypted file's name, when one file is decrypted and it was typed */

static void decrypt_screen(int nsel)
{
    int sel = -1, force = 0; /* -1: start on [Decrypt], so Enter decrypts at once */
    dout[0] = 0;
    for (;;) {
        int nfiles = 0, ready = 0, conflicts = 0, any_prot = 0, one = -1;
        begin_screen();
        char title[64];
        for (int i = 0; i < nents; i++)
            if (is_selected(&ents[i], nsel, i))
                nfiles++, one = i;
        if (nfiles != 1)
            dout[0] = 0;
        snprintf(title, sizeof title, "Decrypt %d file%s", nfiles, nfiles == 1 ? "" : "s");
        header(title);
        rule();
        int list_end = rows - 7;
        for (int i = 0; i < nents; i++) {
            if (!is_selected(&ents[i], nsel, i))
                continue;
            struct match m;
            char out[300], *kp[MAX_SHARES];
            find_key_n(ents[i].h.id, &m, ents[i].keych);
            out_name(ents[i].name, out, sizeof out);
            if (dout[0])
                snprintf(out, sizeof out, "%s", dout);
            int ex = access(out, F_OK) == 0;
            conflicts += ex;
            if (match_ok(&m)) {
                ready++;
                any_prot |= m.prot;
            }
            if (row >= list_end)
                continue;
            cellf(S_BOLD, -1, "  %s  ->  %s%s", ents[i].name, out, ex && !force ? "   (exists: won't be replaced)" : "");
            endl();
            if (match_ok(&m)) {
                int n = match_paths(&m, kp);
                for (int k = 0; k < n && row < list_end; k++) {
                    const char *note = m.prot && k == 0 ? "   (locked: passphrase needed)" : "";
                    cell(c_green(), n == 1 ? "      key:   " : "      share: ", 13);
                    cellp(c_green(), kp[k], cols - 13 - (int)strlen(note));
                    cell(c_green(), note, -1);
                    endl();
                }
            } else if (m.count) {
                char miss[64] = "";
                for (int s = 1; s <= m.count; s++)
                    if (m.share[s] < 0)
                        snprintf(miss + strlen(miss), sizeof miss - strlen(miss), "%s%d", miss[0] ? ", " : "", s);
                cellf(c_red(), -1, "      only %d of %d shares found (missing %s): skipped", m.found, m.count, miss);
                endl();
            } else {
                cell(c_red(), "      no key found here or on any drive: skipped", -1);
                endl();
            }
        }
        rule();
        /* the rows: a key choice for each file with several keys found (its own, hidden files', decoys: one
         * container can have many), the output's name for one file, then the buttons */
        int rt[8 + MAX_CAND], ri[8 + MAX_CAND], nr = 0, nok[8 + MAX_CAND];
        for (int i = 0; i < nents && nr < MAX_CAND; i++) {
            struct match m;
            int ok;
            if (is_selected(&ents[i], nsel, i) && (ok = find_key_n(ents[i].h.id, &m, ents[i].keych)) > 1)
                nok[nr] = ok, rt[nr] = R_KEYCH, ri[nr++] = i;
        }
        if (nfiles == 1)
            rt[nr++] = R_OUT;
        if (conflicts)
            rt[nr++] = R_FORCE;
        rt[nr++] = R_GO;
        rt[nr++] = R_BACK;
        if (sel >= nr || sel < 0)
            sel = nr - 2;
        for (int r = 0; r < nr; r++) {
            const char *rev = r == sel ? S_REV : NULL;
            if (rt[r] == R_KEYCH) {
                struct match m;
                char *kp[MAX_SHARES] = {0};
                find_key_n(ents[ri[r]].h.id, &m, ents[ri[r]].keych);
                if (!match_paths(&m, kp))
                    kp[0] = (char *)"?";
                cellf(NULL, 22, "  Key for %.11s", ents[ri[r]].name);
                cellf(rev, 14, "< %d of %d: ", ents[ri[r]].keych + 1, nok[r]);
                cellp(rev, kp[0], cols - col - 2);
                cell(rev, " >", 2);
            } else if (rt[r] == R_OUT) {
                char out[300];
                out_name(ents[one].name, out, sizeof out);
                cell(NULL, "  Write to            ", 22);
                cellf(rev, -1, "< %s >", dout[0] ? dout : out);
                cell(S_DIM, "  (Enter: type another name)", -1);
            } else if (rt[r] == R_FORCE) {
                cell(NULL, "  Replace existing    ", 22);
                cell(rev ? rev : c_yellow(), force ? "< yes: replace files that are there >" : "< no >", -1);
            } else if (rt[r] == R_GO) {
                if (ready)
                    cellf(rev ? S_REV S_BOLD : S_BOLD, 18, "  [ Decrypt %d ]  ", ready);
                else
                    cell(rev ? rev : S_DIM, "  [ nothing to decrypt: keys missing ]  ", -1);
            } else {
                cell(rev, "  [ Back ]  ", 12);
            }
            endl();
        }
        while (row < rows - 1)
            endl();
        cell(S_DIM, "Up/Down choose  Left/Right change  Enter confirm  r rescan  Esc back", -1);
        end_screen();

        int k = read_key();
        if (pnp_stop || k == K_QUIT || k == K_ESC || k == 'q')
            return;
        if (k == K_UP || k == 'k')
            sel = sel > 0 ? sel - 1 : 0;
        else if (k == K_DOWN || k == 'j' || k == '\t')
            sel = sel < nr - 1 ? sel + 1 : nr - 1;
        else if (k == 'r')
            scan_dests(), scan_keys();
        else if ((k == K_LEFT || k == K_RIGHT || k == ' ' || k == K_ENTER) && rt[sel] == R_FORCE)
            force = !force;
        else if ((k == K_LEFT || k == 'h' || k == K_RIGHT || k == 'l' || k == ' ' || k == K_ENTER) &&
                 rt[sel] == R_KEYCH) {
            int *c = &ents[ri[sel]].keych;
            *c = (*c + (k == K_LEFT || k == 'h' ? nok[sel] - 1 : 1)) % nok[sel];
        } else if ((k == K_ENTER || k == K_RIGHT || k == 'l') && rt[sel] == R_OUT) {
            char name[256];
            snprintf(name, sizeof name, "%s", dout);
            if (input_line_t("Write the decrypted file to", "File name (in this folder):",
                             "A hidden file's key writes into the same name as the container's own file: choose "
                             "another. Enter to use it, Esc to cancel.", name, sizeof name) &&
                !strchr(name, '/'))
                snprintf(dout, sizeof dout, "%s", name);
        }
        else if (k == K_ENTER && rt[sel] == R_BACK)
            return;
        else if (k == K_ENTER && rt[sel] == R_GO && ready) {
            run_decrypt(nsel, force, any_prot);
            return;
        }
    }
}

static int run_decrypt(int nsel, int force, int any_prot)
{
    char *passbuf = pnp_secure_buf(0), err[512]; /* locked and wiped (main.c) */
    int ok = 0, failed = 0, ret = 0;
    term_leave();
    printf("pnp: decrypting\n\n");
    if (any_prot) {
        long n = pnp_read_passphrase(NULL, 0, passbuf, PNP_PASS_MAX, err, sizeof err);
        if (n < 0) {
            printf("pnp: %s\n", err);
            goto done;
        }
        pnp_preset_passphrase(passbuf, (size_t)n);
        explicit_bzero(passbuf, PNP_PASS_MAX);
    }
    for (int i = 0; i < nents && !pnp_stop; i++) {
        if (!is_selected(&ents[i], nsel, i))
            continue;
        struct match m;
        char out[300], *kp[MAX_SHARES];
        find_key_n(ents[i].h.id, &m, ents[i].keych);
        if (!match_ok(&m))
            continue;
        out_name(ents[i].name, out, sizeof out);
        if (dout[0])
            snprintf(out, sizeof out, "%s", dout);
        char shown[256];
        snprintf(shown, sizeof shown, "%s", ents[i].name);
        pnp_clean(shown);
        printf("--- %s\n", shown);
        fflush(stdout);
        int nk = match_paths(&m, kp);
        if (pnp_decrypt(ents[i].name, kp, nk, out, force, NULL, 0) == 0)
            ok++;
        else
            failed++;
    }
    printf("\n%d decrypted%s", ok, failed ? "" : ".");
    if (failed)
        printf(", %d failed (see above).", failed);
    printf("\n");
    set_status(failed ? c_red() : c_green(), "%d file%s decrypted%s", ok, ok == 1 ? "" : "s",
               failed ? ", some failed" : "");
done:
    explicit_bzero(passbuf, PNP_PASS_MAX);
    pnp_clear_passphrase();
    if (!pnp_stop && wait_enter("\nPress Enter to go back to the files.") < 0)
        ret = -1;
    if (pnp_stop)
        ret = -1;
    term_enter();
    return ret;
}

/* ---------------------------------------------------------------- the main loop */

/* Enter in the file list: open a folder, or encrypt or decrypt the selection (or the highlighted file) */
/* ---------------------------------------------------------------- pairs and groups
 * The interactive mode's side of docs/group.md. Every action here runs the very same command as the command line
 * (gcli.c, through pnp_group_cli), outside the full-screen view, so its checks and messages are identical. */

struct gitem {
    char dir[PATH_MAX];
    char label[256];
    int n;
};
static struct gitem *glist;
static int ngroups;
static char gall[8192]; /* every group folder, colon-separated: for checking and receiving */

static void scan_groups(void)
{
    free(glist);
    glist = NULL, ngroups = 0, gall[0] = 0;
    char *dirs[64];
    int n = grp_find_all(NULL, dirs, 64);
    for (int i = 1; i < ndest && n < 64; i++) /* the code cylinders and typed folders too */
        n += grp_find_all(dest[i].path, dirs + n, 64 - n);
    glist = calloc(n ? (size_t)n : 1, sizeof *glist);
    for (int i = 0; glist && i < n; i++) {
        int dup = 0;
        for (int j = 0; j < ngroups; j++)
            dup |= strcmp(glist[j].dir, dirs[i]) == 0;
        struct grp g;
        char err[256], who[48];
        if (!dup && grp_load(dirs[i], &g, err, sizeof err) == 0) {
            struct gitem *it = &glist[ngroups++];
            snprintf(it->dir, sizeof it->dir, "%s", dirs[i]);
            it->n = g.n;
            struct grp_set *cur_set = grp_current_set(&g, grp_today(g.tz_min));
            snprintf(it->label, sizeof it->label, "%s \"%s\"%s: %d members, you are %s%s%s",
                     g.n == 2 ? "Pair" : "Group", g.anon ? "anonymous" : g.name, g.gen > 1 ? " (re-met)" : "", g.n,
                     grp_member_name(&g, g.me, who, sizeof who),
                     grp_bit(g.left, g.me) || grp_bit(g.expelled, g.me) ? ", no longer a member" : "",
                     cur_set ? "" : ", no key set valid today");
            pnp_clean(it->label);
            size_t l = strlen(gall);
            snprintf(gall + l, sizeof gall - l, "%s%s", l ? ":" : "", dirs[i]);
            grp_free(&g);
        }
        free(dirs[i]);
    }
}

/* a full-screen list to choose from, starting at *pos (kept there on return): the index chosen, or -1 (Esc). A
 * status message set by what the last choice ran (say, no drives plugged in) shows above the keys until the next
 * key, so a choice that couldn't go ahead says why instead of seeming to do nothing. */
static int menu_at(const char *title, const char *intro, const char *const *items, int n, int *pos_io)
{
    int pos = *pos_io >= 0 && *pos_io < n ? *pos_io : 0;
    for (;;) {
        begin_screen();
        header(title);
        if (intro) {
            cell(NULL, intro, -1);
            endl();
        }
        rule();
        for (int i = 0; i < n; i++) {
            cell(i == pos ? S_REV : NULL, items[i], -1);
            endl();
        }
        rule();
        if (status[0]) {
            cell(status_style, status, -1);
            endl();
        }
        cell(S_DIM, "Up/Down choose  Enter go  Esc back", -1);
        end_screen();
        int k = read_key();
        status[0] = 0;
        *pos_io = pos;
        if (pnp_stop || k == K_QUIT || k == K_ESC || k == 'q' || k == K_BKSP || k == K_LEFT)
            return -1;
        if (k == K_UP || k == 'k')
            pos = pos > 0 ? pos - 1 : n - 1;
        else if (k == K_DOWN || k == 'j')
            pos = pos < n - 1 ? pos + 1 : 0;
        else if (k == K_ENTER || k == K_RIGHT)
            return pos;
        *pos_io = pos;
    }
}

static int menu(const char *title, const char *intro, const char *const *items, int n)
{
    int pos = 0;
    return menu_at(title, intro, items, n, &pos);
}

/* runs one group command off the full screen, then waits for Enter: its exit status */
static int run_group(const char *what, int argc, char **argv)
{
    term_leave();
    printf("pnp: %s\n\n", what);
    fflush(stdout);
    int r = pnp_group_cli(argc, argv);
    fflush(stdout);
    if (!pnp_stop)
        wait_enter("\nPress Enter to go back.");
    term_enter();
    refresh_all();
    scan_groups();
    return r;
}

/* the pnp sticks plugged in (pnp-courier-setup): a path chosen, malloc'd, or NULL */
static const char *sticks_dir(void)
{
#ifdef PNP_TEST
    return getenv("PNP_TEST_STICKS"); /* test hook: sticks as files in a folder */
#else
    return NULL;
#endif
}

static char *pick_stick(const char *title, const char *intro, const char *exclude, int allow_none)
{
    char *paths[32], labels[33][300];
    const char *items[33];
    int n = cs_find_devices(sticks_dir(), paths, 32), m = 0;
    char *keep[33];
    for (int i = 0; i < n; i++) {
        if (exclude && strcmp(paths[i], exclude) == 0) {
            free(paths[i]);
            continue;
        }
        struct cstore c;
        char err[256];
        static const char *const role[] = {"courier", "self drive", "kill card"};
        if (cs_open(&c, paths[i], err, sizeof err) == 0) {
            snprintf(labels[m], sizeof labels[m], "%s  (a %s, member %d, %llu MiB)", paths[i], role[c.role],
                     c.owner + 1, (unsigned long long)(c.capacity >> 20));
            cs_close(&c);
        } else {
            snprintf(labels[m], sizeof labels[m], "%s  (blank pnp drive)", paths[i]);
        }
        pnp_clean(labels[m]);
        items[m] = labels[m], keep[m++] = paths[i];
    }
    if (allow_none)
        items[m] = "none", keep[m++] = NULL;
    if (m == 0) {
        set_status(c_yellow(), "No pnp drives found. Plug them in; a new drive needs sudo pnp-courier-setup /dev/sdX "
                                "first (man pnp-courier-setup)");
        return NULL;
    }
    int c = menu(title, intro, items, m);
    char *chosen = c >= 0 && keep[c] ? strdup(keep[c]) : NULL;
    for (int i = 0; i < m; i++)
        free(keep[i]);
    return chosen;
}

/* a member of the group in gdir (not me, still in it): its number as text, "all", or "" on Esc */
static void pick_member(const char *gdir, const char *title, int allow_all, char *out, size_t len)
{
    out[0] = 0;
    struct grp g;
    char err[256];
    if (grp_load(gdir, &g, err, sizeof err) < 0)
        return;
    static char names[GRP_MAX_MEMBERS + 1][64];
    const char *items[GRP_MAX_MEMBERS + 1];
    int num[GRP_MAX_MEMBERS + 1], m = 0;
    for (int i = 0; i < g.n; i++)
        if (i != g.me && !grp_bit(g.left, i) && !grp_bit(g.expelled, i)) {
            grp_member_name(&g, i, names[m], sizeof names[m]);
            pnp_clean(names[m]);
            items[m] = names[m], num[m++] = i + 1;
        }
    if (allow_all && m > 1)
        items[m] = "everyone", num[m++] = 0;
    grp_free(&g);
    int c = m ? menu(title, NULL, items, m) : -1;
    if (c >= 0) {
        if (num[c])
            snprintf(out, len, "%d", num[c]);
        else
            snprintf(out, len, "all");
    }
}

/* which group, when there's more than one: an index into glist, or -1 */
static int pick_group(const char *title)
{
    if (ngroups == 1)
        return 0;
    const char *items[64];
    for (int i = 0; i < ngroups && i < 64; i++)
        items[i] = glist[i].label;
    return ngroups ? menu(title, NULL, items, ngroups < 64 ? ngroups : 64) : -1;
}

/* where an import goes: a code cylinder (or a typed folder); NULL on Esc */
static char *pick_cylinder(void)
{
    const char *items[MAX_DEST + 1];
    char labels[MAX_DEST][PATH_MAX + 40];
    int m = 0;
    for (int i = 1; i < ndest; i++) {
        snprintf(labels[m], sizeof labels[m], "%s", dest[i].path);
        pnp_clean(labels[m]);
        items[m] = labels[m], m++;
    }
    items[m++] = "type a folder...";
    int c = menu("Where should the group go?", "Your code cylinder: only on a machine you fully control, alone.",
                 items, m);
    if (c < 0)
        return NULL;
    if (c < m - 1)
        return strdup(dest[c + 1].path);
    char typed[PATH_MAX] = "";
    if (!input_line("The folder to put the group in (on your code cylinder):", typed, sizeof typed))
        return NULL;
    if (typed[0] == '~') {
        const char *home = getenv("HOME");
        char t[PATH_MAX];
        snprintf(t, sizeof t, "%s%s", home ? home : "", typed + 1);
        snprintf(typed, sizeof typed, "%s", t);
    }
    return strdup(typed);
}

static void meeting(const char *from)
{
    char *self = pick_stick("Your self drive", "It stays with you: only your own laptop touches it.", NULL, 0);
    if (!self)
        return;
    char *cour = pick_stick("Your courier", "It goes to one member at a time and comes straight back.", self, 0);
    if (!cour) {
        free(self);
        return;
    }
    char *argv[12];
    int argc = 0;
    argv[argc++] = "pnp", argv[argc++] = "--meet", argv[argc++] = "--self", argv[argc++] = self;
    argv[argc++] = "--courier", argv[argc++] = cour;
    if (sticks_dir())
        argv[argc++] = "--sticks", argv[argc++] = (char *)sticks_dir();
    if (from)
        argv[argc++] = "--from", argv[argc++] = (char *)from;
    argv[argc] = NULL;
    if (run_group(from ? "re-meeting" : "the meeting", argc, argv) == 0)
        set_status(c_green(), "The meeting is done for you: at home, alone, import it (p, then Import)");
    free(self), free(cour);
}

static void import_meeting(void)
{
    char *self = pick_stick("Import: which is your self drive?", "At home, alone, on a machine you fully control.",
                            NULL, 0);
    if (!self)
        return;
    char *dest_dir = pick_cylinder();
    char *card = dest_dir ? pick_stick("A kill card?", "A third drive for half your emergency keys, kept apart "
                                                       "from the cylinder (or none).", self, 1)
                          : NULL;
    if (dest_dir) {
        char *argv[8];
        int argc = 0;
        argv[argc++] = "pnp", argv[argc++] = "--import", argv[argc++] = self, argv[argc++] = dest_dir;
        if (card)
            argv[argc++] = "--kill-card", argv[argc++] = card;
        argv[argc] = NULL;
        if (run_group("importing the meeting", argc, argv) == 0)
            set_status(c_green(), "Imported: the group is on your code cylinder");
    }
    free(self), free(dest_dir), free(card);
}

static void group_actions(int gi)
{
    char gdir[PATH_MAX];
    snprintf(gdir, sizeof gdir, "%s", glist[gi].dir);
    const char *items[] = {"Info: what's left, who can read what, warnings",
                           "Report keys compromised (a kill notice)...",
                           "Leave this group (or end this pair)...",
                           "Re-meet: start the group's next meeting...",
                           "Back"};
    int c = menu(glist[gi].label, NULL, items, 5);
    if (c == 0) {
        char *argv[] = {"pnp", "--info", "--groups", gdir, NULL};
        run_group("info", 4, argv);
    } else if (c == 1) {
        const char *scopes[] = {"The whole group", "One member's keys (a stolen or lost cylinder)", "Back"};
        int sc = menu("Report keys compromised",
                      "The notice is written to this folder: other members add their signature, then you send it to "
                      "everyone.", scopes, 3);
        char member[16] = "", scope[32];
        if (sc == 1)
            pick_member(gdir, "Whose keys?", 0, member, sizeof member);
        if (sc == 0 || (sc == 1 && member[0])) {
            snprintf(scope, sizeof scope, sc == 0 ? "group" : "member:%s", member);
            char *argv[] = {"pnp", "--kill", scope, "--groups", gdir, NULL};
            run_group("a kill notice", 5, argv);
        }
    } else if (c == 2) {
        const char *yn[] = {"No, go back", "Yes: end my keys in this group"};
        if (menu("Leave this group?", "Your keys for it are wiped. What the others already received stays with them.",
                 yn, 2) == 1) {
            char *argv[] = {"pnp", "--leave", "--groups", gdir, NULL};
            run_group("leaving the group", 4, argv);
        }
    } else if (c == 3) {
        meeting(gdir);
    }
}

static void groups_screen(void)
{
    scan_groups();
    int pos = 0;
    for (;;) {
        const char *items[70];
        int m = 0;
        for (int i = 0; i < ngroups && m < 64; i++)
            items[m++] = glist[i].label;
        int first_action = m;
        items[m++] = "Start or join a meeting...";
        items[m++] = "Import a meeting (at home, alone)...";
        items[m++] = "Check a new drive before a meeting...";
        items[m++] = "Back to the files";
        int c = menu_at("Pairs and groups", ngroups ? "Your groups (Enter for more), and what you can do:"
                                                 : "No groups on your drives yet. Meet in person to make one:",
                        items, m, &pos);
        if (c < 0 || c == m - 1)
            return;
        if (c < first_action)
            group_actions(c);
        else if (c == first_action)
            meeting(NULL);
        else if (c == first_action + 1)
            import_meeting();
        else if (c == first_action + 2) {
            char *st = pick_stick("Check which drive?", "It's written all over and read back: it must be blank or "
                                                         "unneeded.", NULL, 0);
            if (st) {
                char *argv[] = {"pnp", "--courier-check", st, NULL};
                run_group("checking the drive", 3, argv);
                free(st);
            }
        }
    }
}

/* s on a file: seal it, sign it, or send it */
static void file_actions(const struct entry *e)
{
    if (!e || e->dir || !is_plain(e)) {
        set_status(c_yellow(), "Choose a file to seal, sign or send");
        return;
    }
    scan_groups();
    if (!ngroups) {
        set_status(c_yellow(), "No groups on your drives: plug in your code cylinder (or meet first: p)");
        return;
    }
    int gi = pick_group("Seal, sign or send with which group?");
    if (gi < 0)
        return;
    char gdir[PATH_MAX], name[PATH_MAX], who[16];
    snprintf(gdir, sizeof gdir, "%s", glist[gi].dir);
    snprintf(name, sizeof name, "%s", e->name);
    int group = glist[gi].n >= 3;
    const char *pair_items[] = {"Seal it for the other person (proves nothing to anyone else)",
                                "Send it, encrypted (deniable)", "Back"};
    const char *group_items[] = {"Sign it (every other member can check it; you can't deny it)",
                                 "Send it, encrypted and signed", "Send it, encrypted, unsigned (deniable)",
                                 "Seal it for one member (proves nothing to anyone else)", "Back"};
    char title[PATH_MAX + 16];
    snprintf(title, sizeof title, "%s", name);
    pnp_clean(title);
    int c = group ? menu(title, glist[gi].label, group_items, 5) : menu(title, glist[gi].label, pair_items, 3);
    int act = group ? c : c == 0 ? 3 : c == 1 ? 2 : -1; /* the pair's choices, as the group's numbers */
    if (act == 0) {
        char *argv[] = {"pnp", "--sign", name, "--groups", gdir, NULL};
        run_group("signing", 5, argv);
    } else if (act == 1 || act == 2) {
        pick_member(gdir, "Send to whom?", 1, who, sizeof who);
        const char *pads[] = {"No padding: as long as the file (uses the least pad)",
                              "Pad to the next power of two, at least 4 KiB (hides the length roughly; can use twice "
                              "the pad)",
                              "Pad to a size I type (bytes; K, M, G for powers of 1024)", "Back"};
        int pc = who[0] ? menu("Pad the message?", "Padding hides how long the file is, but uses up pool pad like the "
                               "file itself", pads, 4) : -1;
        char padopt[48] = "--pad", size[24] = "";
        if (pc == 2 && input_line_t("Pad the message to", "The message file's size:",
                                    "At least the file + about 100 bytes. Enter to use it, Esc to cancel.", size,
                                    sizeof size))
            snprintf(padopt, sizeof padopt, "--pad=%s", size);
        else if (pc == 2)
            pc = -1;
        if (pc >= 0 && pc <= 2) {
            char *argv[10] = {"pnp", "--send", name, "--to", who, "--groups", gdir};
            int n = 7;
            if (act == 1)
                argv[n++] = "--sign";
            if (pc)
                argv[n++] = padopt;
            argv[n] = NULL;
            run_group("sending", n, argv);
        }
    } else if (act == 3) {
        pick_member(gdir, "Seal it for whom?", 0, who, sizeof who);
        if (who[0]) {
            char *argv[] = {"pnp", "--seal", name, "--to", who, "--groups", gdir, NULL};
            run_group("sealing", 7, argv);
        }
    }
}

/* Enter on a seal, a signature, a group message or a kill notice: 1 if handled */
static int group_file(const struct entry *e)
{
    if (!e || e->dir)
        return 0;
    char base[PATH_MAX];
    scan_groups();
    if (ends_with(e->name, ".pnp.seal") || ends_with(e->name, ".pnp.sig")) {
        int seal = ends_with(e->name, ".pnp.seal");
        snprintf(base, sizeof base, "%.*s", (int)(strlen(e->name) - (seal ? 9 : 8)), e->name);
        char *argv[] = {"pnp", seal ? "--check-seal" : "--verify-sig", base, (char *)e->name, "--groups", gall, NULL};
        run_group(seal ? "checking the seal" : "checking the signature", 6, argv);
        return 1;
    }
    if (ends_with(e->name, ".pnp-signed")) {
        char *argv[] = {"pnp", "--verify-sig", (char *)e->name, "--groups", gall, NULL};
        run_group("checking the signed message", 5, argv);
        return 1;
    }
    if (ends_with(e->name, ".pnp-kill")) {
        const char *yn[] = {"No, go back", "Yes: add my signature (a confirmation that these keys are compromised)"};
        if (menu("A kill notice", "Add your signature to it? Only if you know the keys really are compromised.", yn,
                 2) == 1) {
            char *argv[] = {"pnp", "--kill-sign", (char *)e->name, "--groups", gall, NULL};
            run_group("co-signing the kill notice", 5, argv);
        }
        return 1;
    }
    if (ends_with(e->name, ".pnp") && e->h.kind == H_NONE && ngroups) { /* no pnp header: a group message */
        char *argv[] = {"pnp", "--receive", (char *)e->name, "--groups", gall, NULL};
        run_group("receiving the message", 5, argv);
        return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------- PNP Remote (rcli.c) */

#define S_BLINK "\033[5m"

/* The warning before every remote encrypt and decrypt: full screen, flashing (the blink attribute where the
 * terminal has it, and the colours swapping every half second where it doesn't), with "No, go back" chosen at first,
 * so Enter alone never continues. 1 to continue, 0 to go back. */
static int remote_warning_screen(const char *what)
{
    int pos = 0, phase = 0;
    for (;;) {
        begin_screen();
        const char *hot = phase ? S_REV S_BOLD : S_BOLD;
        char bar[512];
        snprintf(bar, sizeof bar, "%s%s%s", color ? (phase ? "\033[41;97m" : "\033[31m") : "", hot, S_BLINK);
        cell(bar, "  !!!  WARNING: COMPUTATIONAL SECURITY MODE  !!!  ", -1);
        endl();
        int compact = rows < 28; /* a short terminal: without the blank lines it all fits in 22 rows */
        if (!compact)
            endl();
        for (int i = 1; RM_WARNING_LINES[i]; i++) {
            if (compact && !RM_WARNING_LINES[i][0])
                continue;
            cell(c_red(), "    ", 4);
            cell(i == 19 ? S_BOLD : NULL, RM_WARNING_LINES[i], -1);
            endl();
        }
        if (!compact)
            endl();
        cellf(S_BOLD, -1, "About to: %s", what);
        endl();
        rule();
        const char *items[] = {"No, go back", "I understand, continue"};
        for (int i = 0; i < 2; i++) {
            cell(i == pos ? S_REV : NULL, items[i], -1);
            endl();
        }
        rule();
        cell(S_DIM, "Up/Down choose  Enter go  Esc back", -1);
        end_screen();
        struct pollfd pf = {STDIN_FILENO, POLLIN, 0};
        int r = poll(&pf, 1, 500);
        if (pnp_stop)
            return 0;
        if (r == 0) { /* no key for half a second: flash */
            phase = !phase;
            continue;
        }
        int k = read_key();
        if (k == K_QUIT || k == K_ESC || k == 'q' || k == K_BKSP || k == K_LEFT)
            return 0;
        if (k == K_UP || k == 'k' || k == K_DOWN || k == 'j')
            pos = !pos;
        else if (k == K_ENTER || k == K_RIGHT)
            return pos == 1;
    }
}

/* runs one remote command off the full screen, then waits for Enter: its exit status */
static int run_remote(const char *what, int argc, char **argv)
{
    term_leave();
    printf("pnp: %s\n\n", what);
    fflush(stdout);
    int r = pnp_remote_cli(argc, argv);
    fflush(stdout);
    if (!pnp_stop)
        wait_enter("\nPress Enter to go back.");
    term_enter();
    refresh_all();
    return r;
}

static int rformat = 2; /* what the remote screen makes: Remote v2, or v1 (--remote-format 1) for comparison */

/* the files in the current folder whose header is of kind rkind: one chosen (malloc'd), or NULL */
#define R_ID_ANYPUB 100 /* for pick_remote_file: a public identity, as a file or as text */
#define R_ANYBUNDLE 101 /* a bundle made for you, or a drop bundle */

static char *pick_remote_file(const char *title, const char *intro, int rkind)
{
    const char *items[64];
    int n = 0;
    for (int i = 0; i < nents && n < 64; i++)
        if (!ents[i].dir && (ents[i].h.rkind == rkind ||
                             (rkind == R_ID_ANYPUB && (ents[i].h.rkind == R_ID_PUB || ents[i].h.rkind == R_IDTEXT ||
                                                       ents[i].h.rkind == R_UPGRADE)) ||
                             (rkind == R_ANYBUNDLE && (ents[i].h.rkind == R_BUNDLE || ents[i].h.rkind == R_DROP))))
            items[n++] = ents[i].name;
    if (!n) {
        static const char *const what[] = {"", "remote packages", "public identities (.pnp-id.pub)",
                                           "private identities (.pnp-id)", "key bundles (.pnp-bundle)",
                                           "private key bundles", "remote signatures", "signed messages",
                                           "public identities as text", "drop bundles (.pnp-drop)",
                                           "private drop bundles (.pnp-drop.key)", "upgrade statements"};
        set_status(c_yellow(), "No %s in this folder", rkind == R_ID_ANYPUB    ? "public identities"
                                                       : rkind == R_ANYBUNDLE ? "key bundles or drop bundles"
                                                                              : what[rkind]);
        return NULL;
    }
    int c = menu(title, intro, items, n);
    return c < 0 ? NULL : strdup(items[c]);
}

/* the private bundle for a package: beside it, or at the top of the current folder or a drive (the cylinder) */
static int find_bundle_key(const char *pkg, char *out, size_t len)
{
    char err[512];
    struct rm_pkg p;
    struct rm_bkey k;
    if (rm_pkg_peek(pkg, &p, err, sizeof err) < 0)
        return -1;
    for (int d = -1; d < ndest; d++) {
        const char *dir = d < 0 ? "." : dest[d].path;
        DIR *dp = opendir(dir);
        struct dirent *e;
        while (dp && (e = readdir(dp))) {
            if (!ends_with(e->d_name, ".pnp-bundle.key") && !ends_with(e->d_name, ".pnp-drop.key"))
                continue;
            snprintf(out, len, "%s/%s", dir, e->d_name);
            if (rm_bkey_read(out, &k, NULL, 0, err, sizeof err) == 0 && !memcmp(k.id, p.bundle_id, RM_ID_LEN)) {
                closedir(dp);
                return 0;
            }
        }
        if (dp)
            closedir(dp);
    }
    return -1;
}

static void remote_decrypt(const char *name)
{
    char what[PATH_MAX + 32], bkey[PATH_MAX];
    snprintf(what, sizeof what, "decrypt the remote package %s", name);
    pnp_clean(what);
    if (!remote_warning_screen(what))
        return;
    int have = find_bundle_key(name, bkey, sizeof bkey) == 0;
    char *bk[1] = {bkey};
    term_leave();
    printf("pnp: decrypting %s\n\n", name);
    fflush(stdout);
    pnp_remote_decrypt(name, bk, have, NULL, 0, NULL, 0);
    fflush(stdout);
    if (!pnp_stop)
        wait_enter("\nPress Enter to go back.");
    term_enter();
    refresh_all();
}

/* ---- typing or pasting text (a message to sign, a signed message or an identity to check) */

struct ed {
    char *b;
    size_t n, cap, cur, max;
};

static int ed_insert(struct ed *e, const char *s, size_t k)
{
    if (e->n + k > e->max)
        return -1;
    if (e->n + k + 1 > e->cap) {
        size_t cap = e->cap ? e->cap * 2 : 4096;
        while (cap < e->n + k + 1)
            cap *= 2;
        char *q = realloc(e->b, cap);
        if (!q)
            return -1;
        e->b = q, e->cap = cap;
    }
    memmove(e->b + e->cur + k, e->b + e->cur, e->n - e->cur);
    memcpy(e->b + e->cur, s, k);
    e->n += k, e->cur += k;
    e->b[e->n] = 0;
    return 0;
}

/* the start of the UTF-8 character before p, and of the one after */
static size_t u8_prev(const char *b, size_t p)
{
    while (p > 0 && (b[--p] & 0xc0) == 0x80)
        ;
    return p;
}
static size_t u8_next(const char *b, size_t n, size_t p)
{
    if (p < n)
        for (p++; p < n && (b[p] & 0xc0) == 0x80; p++)
            ;
    return p;
}

/* the screen rows the text wraps into, width w: where each starts and ends (the end excludes a "\n") */
static size_t ed_rows(const struct ed *e, int w, size_t **start, size_t **end)
{
    size_t nr = 0, cap = 64;
    *start = malloc(cap * sizeof **start), *end = malloc(cap * sizeof **end);
    if (!*start || !*end)
        return 0;
    for (size_t p = 0;;) {
        size_t q = p;
        int c = 0;
        while (q < e->n && e->b[q] != '\n' && c < w)
            q = u8_next(e->b, e->n, q), c++;
        if (nr == cap) { /* out of memory: the rows so far */
            size_t *a = realloc(*start, 2 * cap * sizeof *a);
            if (!a)
                break;
            *start = a;
            size_t *z = realloc(*end, 2 * cap * sizeof *z);
            if (!z)
                break;
            *end = z, cap *= 2;
        }
        (*start)[nr] = p, (*end)[nr] = q, nr++;
        if (q < e->n && e->b[q] == '\n')
            p = q + 1;
        else if (q < e->n)
            p = q; /* wrapped: the next row goes on from here */
        else
            break;
    }
    return nr;
}

static size_t ed_row_of(const size_t *start, size_t nr, size_t pos)
{
    size_t r = 0;
    for (size_t i = 0; i < nr; i++)
        if (start[i] <= pos)
            r = i;
    return r;
}

/* draws text from a to b (bytes) in style: its width in characters */
static int ed_piece(const char *style, const char *a, size_t len)
{
    char buf[1024];
    int w = 0;
    size_t k = len < sizeof buf - 1 ? len : sizeof buf - 1;
    if (k) /* an empty editor has no buffer yet: memcpy from NULL is undefined even for 0 bytes */
        memcpy(buf, a, k);
    buf[k] = 0;
    for (size_t i = 0; i < k; i++)
        w += (buf[i] & 0xc0) != 0x80;
    if (w)
        cell(style, buf, w);
    return w;
}

static void ed_draw(const char *title, const char *intro, const struct ed *e, size_t *vtop, int paste)
{
    begin_screen();
    header(title);
    cell(NULL, intro, -1);
    endl();
    rule();
    int h = rows - row - 3;
    if (h < 1)
        h = 1;
    size_t *start, *end, nr = ed_rows(e, cols > 1 ? cols - 1 : 1, &start, &end);
    size_t cr = ed_row_of(start, nr, e->cur);
    if (cr < *vtop)
        *vtop = cr;
    if (cr >= *vtop + (size_t)h)
        *vtop = cr - (size_t)h + 1;
    for (int i = 0; i < h; i++) {
        size_t r = *vtop + (size_t)i;
        if (r < nr) {
            if (r == cr) {
                ed_piece(NULL, e->b + start[r], e->cur - start[r]);
                size_t nx = e->cur < end[r] ? u8_next(e->b, e->n, e->cur) : e->cur;
                if (nx > e->cur)
                    ed_piece(S_REV, e->b + e->cur, nx - e->cur);
                else
                    cell(S_REV, " ", 1);
                ed_piece(NULL, e->b + nx, end[r] - nx);
            } else {
                ed_piece(NULL, e->b + start[r], end[r] - start[r]);
            }
        }
        endl();
    }
    free(start);
    free(end);
    rule();
    if (status[0])
        cell(status_style, status, -1);
    else
        cellf(S_DIM, -1, "%zu bytes", e->n);
    endl();
    cell(S_DIM, paste ? "Paste the text, then Esc to check it  (arrows move, Backspace deletes)"
                      : "Esc when you're done (sign it, keep writing, or throw it away)  Enter new line  arrows move",
         -1);
    end_screen();
}

/* a byte source for pnp_key_decode that first gives back bytes already read (an Esc and what followed it) */
struct pushback {
    int c[2], n, i;
};
static int pushback_byte(void *ctx, int wait_ms)
{
    struct pushback *p = ctx;
    if (p->i < p->n)
        return p->c[p->i++];
    return stdin_byte(NULL, wait_ms);
}

/* The editor: e (kept across calls) is edited until the person chooses done_label (1) or leaves (0). The screen is
 * redrawn only when no more input is waiting, so a pasted signed message (40 KB) goes in at once instead of a
 * redraw per byte. A pasted "\r\n" is one line break. */
static int editor(const char *title, const char *intro, const char *done_label, struct ed *e, int paste)
{
    size_t vtop = 0;
    int last = 0;
    status[0] = 0;
    for (;;) {
        struct pollfd pf = {STDIN_FILENO, POLLIN, 0};
        if (unread < 0 && poll(&pf, 1, 0) <= 0)
            ed_draw(title, intro, e, &vtop, paste);
        int c = stdin_byte(NULL, -1);
        if (c == PNP_KEY_EINTR) {
            if (pnp_stop)
                return 0;
            continue;
        }
        if (c == PNP_KEY_EOF)
            return 0;
        int prev = last;
        last = c;
        if (c == '\n' && prev == '\r')
            continue;
        int k = c;
        if (c == 27) {
            /* Esc alone finishes; Esc [ or Esc O starts an arrow key's sequence. Anything else after the Esc is kept
             * as the next key (pnp_key_decode would swallow it), so Esc then Enter typed quickly both count. */
            int s0 = stdin_byte(NULL, 50);
            if (s0 == '[' || s0 == 'O') {
                struct pushback pb = {{27, s0}, 2, 0};
                k = pnp_key_decode(pushback_byte, &pb);
            } else {
                k = K_ESC;
                unread = s0 >= 0 ? s0 : -1;
            }
        } else if (c == '\r' || c == '\n') {
            k = K_ENTER;
        } else if (c == 127 || c == 8) {
            k = K_BKSP;
        } else if (c == 3 || c == 4) {
            k = K_ESC;
        }
        status[0] = 0;
        size_t *start, *end, nr;
        switch (k) {
        case K_ENTER:
            if (ed_insert(e, "\n", 1) < 0)
                set_status(c_red(), "That's as long as it can be");
            break;
        case K_BKSP:
            if (e->cur) {
                size_t p = u8_prev(e->b, e->cur);
                memmove(e->b + p, e->b + e->cur, e->n - e->cur);
                e->n -= e->cur - p, e->cur = p;
                e->b[e->n] = 0;
            }
            break;
        case K_LEFT: e->cur = e->b ? u8_prev(e->b, e->cur) : 0; break;
        case K_RIGHT: e->cur = e->b ? u8_next(e->b, e->n, e->cur) : 0; break;
        case K_UP: case K_DOWN: case K_PGUP: case K_PGDN: case K_HOME: case K_END:
            if (!e->b)
                break;
            nr = ed_rows(e, cols > 1 ? cols - 1 : 1, &start, &end);
            if (nr) {
                size_t r = ed_row_of(start, nr, e->cur), col_ = 0, step = k == K_PGUP || k == K_PGDN ? 10 : 1;
                for (size_t p = start[r]; p < e->cur; p = u8_next(e->b, e->n, p))
                    col_++;
                if (k == K_HOME)
                    e->cur = start[r];
                else if (k == K_END)
                    e->cur = end[r];
                else {
                    size_t t = k == K_UP || k == K_PGUP ? (r > step ? r - step : 0) : (r + step < nr ? r + step : nr - 1);
                    size_t p = start[t];
                    for (size_t i = 0; i < col_ && p < end[t]; i++)
                        p = u8_next(e->b, e->n, p);
                    e->cur = p;
                }
            }
            free(start);
            free(end);
            break;
        case K_ESC: {
            if (!e->n)
                return 0;
            const char *items[] = {done_label, paste ? "Keep editing" : "Keep writing", "Throw it away"};
            int ch = menu(title, NULL, items, 3);
            if (ch == 0)
                return 1;
            if (ch == 2)
                return 0;
            break;
        }
        default:
            if (k == '\t') /* a tab as four spaces: the screen shows no tabs */
                k = ' ', ed_insert(e, "   ", 3);
            if (k >= 32 && k < 256 && k != 127) {
                char ch = (char)k;
                if (ed_insert(e, &ch, 1) < 0)
                    set_status(c_red(), "That's as long as it can be");
            }
        }
    }
}

/* ---- showing text to copy: a signed message, a public identity */

/* hands text to the terminal's clipboard (OSC 52: xterm, kitty, WezTerm, foot, iTerm2, Windows Terminal...) */
static void osc52(const char *text)
{
    char *b = rs_b64((const uint8_t *)text, strlen(text));
    if (!b)
        return;
    adds("\033]52;c;");
    adds(b);
    adds("\a");
    flush_screen();
    free(b);
}

static int save_text(const char *path, const char *text)
{
    char err[1024];
    struct pnp_out o;
    if (pnp_out_open(&o, path, 0644, err, sizeof err) < 0) {
        set_status(c_red(), "%s", err);
        return -1;
    }
    int r = -1;
    if (pnp_write_all(o.fd, text, strlen(text)) < 0)
        set_status(c_red(), "can't write %s: %s", path, strerror(errno));
    else if (pnp_out_commit(&o, 0, err, sizeof err) < 0)
        set_status(c_red(), "%s", err);
    else
        r = 0;
    pnp_out_discard(&o);
    return r;
}

static void show_text(const char *title, const char *intro, const char *text, const char *default_name)
{
    size_t vtop = 0, nl = 0;
    for (const char *p = text; *p; p++)
        nl += *p == '\n';
    status[0] = 0;
    for (;;) {
        begin_screen();
        header(title);
        cell(NULL, intro, -1);
        endl();
        rule();
        int h = rows - row - 3;
        if (h < 1)
            h = 1;
        const char *p = text;
        for (size_t i = 0; i < vtop && *p; i++)
            p = strchr(p, '\n') ? strchr(p, '\n') + 1 : p + strlen(p);
        for (int i = 0; i < h; i++) {
            const char *q = *p ? strchr(p, '\n') : NULL;
            size_t l = q ? (size_t)(q - p) : strlen(p);
            char line[1024];
            snprintf(line, sizeof line, "%.*s", (int)(l < sizeof line - 1 ? l : sizeof line - 1), p);
            cell(NULL, line, -1);
            endl();
            p += l + (q != NULL);
        }
        rule();
        if (status[0])
            cell(status_style, status, -1);
        else
            cellf(S_DIM, -1, "%zu lines, %zu bytes", nl, strlen(text));
        endl();
        cell(S_DIM, "c copy (terminal clipboard)  w save to a file  p show on the plain screen to select  "
                    "Up/Down scroll  Esc back", -1);
        end_screen();
        int k = read_key();
        if (pnp_stop || k == K_QUIT || k == K_ESC || k == 'q' || k == K_LEFT)
            return;
        status[0] = 0;
        size_t maxtop = nl > (size_t)h ? nl - (size_t)h : 0;
        if (k == K_UP || k == 'k')
            vtop = vtop ? vtop - 1 : 0;
        else if (k == K_DOWN || k == 'j')
            vtop = vtop < maxtop ? vtop + 1 : maxtop;
        else if (k == K_PGUP)
            vtop = vtop > (size_t)h ? vtop - (size_t)h : 0;
        else if (k == K_PGDN)
            vtop = vtop + (size_t)h < maxtop ? vtop + (size_t)h : maxtop;
        else if (k == 'c') {
            osc52(text);
            set_status(c_green(), "Handed to your terminal's clipboard (OSC 52). Nothing pasted? Your terminal doesn't "
                                  "allow it: use w or p");
        } else if (k == 'w') {
            char name[PATH_MAX];
            snprintf(name, sizeof name, "%s", default_name);
            if (input_line_t("Save to a file", "File name (in this folder, or a path):",
                             "Enter to save, Esc to cancel. An existing file is never replaced.", name, sizeof name) &&
                save_text(name, text) == 0) {
                set_status(c_green(), "Saved %s", name);
                refresh_all();
            }
        } else if (k == 'p') {
            term_leave();
            fputs("\n", stdout);
            fputs(text, stdout);
            fflush(stdout);
            if (!pnp_stop)
                wait_enter("\nSelect the text above (from its -----BEGIN line to its -----END line), copy it, then "
                           "press Enter to go back.");
            term_enter();
        }
    }
}

/* ---- PNP Remote signatures and text forms */

/* off the full screen: checks a pasted signed message, or trusts a pasted identity (fingerprint, compared with
 * expect when it isn't empty, then yes) */
static void remote_paste(const char *expect)
{
    struct ed e = {NULL, 0, 0, 0, 4 * RS_TEXT_MAX};
    if (editor("Paste a signed message, or someone's public identity",
               "Paste the whole text, from its -----BEGIN line to its -----END line", "Check it", &e, 1)) {
        int id = strstr(e.b, "-----BEGIN PNP PUBLIC IDENTITY-----") && !strstr(e.b, "-----BEGIN PNP SIGNED MESSAGE-----");
        term_leave();
        printf("pnp: %s\n\n", id ? "trusting an identity: compare the fingerprint, then type yes"
                                 : "checking a signed message");
        fflush(stdout);
        if (id)
            pnp_remote_trust_text(e.b, e.n, expect);
        else
            pnp_remote_verify_text(e.b, e.n);
        fflush(stdout);
        if (!pnp_stop)
            wait_enter("\nPress Enter to go back.");
        term_enter();
        refresh_all();
    }
    free(e.b);
}

/* write a message, sign it with a private identity, then show the signed message to copy or save */
static void remote_write_sign(void)
{
    int have = 0;
    for (int i = 0; i < nents; i++)
        have += !ents[i].dir && ents[i].h.rkind == R_ID_PRIV;
    if (!have) {
        set_status(c_yellow(), "No private identity (.pnp-id) in this folder: make one first (Make my identity)");
        return;
    }
    struct ed e = {NULL, 0, 0, 0, RS_TEXT_MAX};
    while (editor("Write a message to sign",
                  "Signed with your remote identity: whoever trusts it can check it's from you (computational)",
                  "Sign it", &e, 0)) {
        char *id = pick_remote_file("Sign it as which identity?", "Your private identity", R_ID_PRIV), *armored = NULL;
        if (!id)
            continue;
        term_leave();
        printf("pnp: signing your message\n\n");
        fflush(stdout);
        int r = pnp_remote_sign_text(id, e.b, e.n, &armored, rformat);
        if (r && !pnp_stop)
            wait_enter("\nPress Enter to go back to your message.");
        term_enter();
        free(id);
        if (r == 0) {
            show_text("Your signed message", "Copy it into an email, a chat or a document: anyone who trusts your "
                      "identity can check it (pnp, R, Check a signed message)", armored, "message.pnp-rsig.txt");
            free(armored);
            break;
        }
    }
    if (e.b)
        explicit_bzero(e.b, e.cap);
    free(e.b);
}

/* a public identity as text, to copy or save */
static void remote_share(void)
{
    char *pub = pick_remote_file("Share which identity?", "Your public identity (.pnp-id.pub)", R_ID_PUB), *t = NULL;
    if (!pub)
        return;
    term_leave();
    int r = pnp_remote_export_text(pub, &t);
    if (r && !pnp_stop)
        wait_enter("\nPress Enter to go back.");
    term_enter();
    if (r == 0) {
        char name[PATH_MAX];
        snprintf(name, sizeof name, "%s", pub);
        if (ends_with(name, ".pub"))
            name[strlen(name) - 4] = 0;
        strncat(name, ".txt", sizeof name - strlen(name) - 1);
        show_text("Your public identity, as text",
                  "Share it anywhere; each correspondent must still compare its fingerprint with you another way",
                  t, name);
    }
    free(t);
    free(pub);
}

static void remote_sign_file(const struct entry *e)
{
    char *id = pick_remote_file("Sign it as which identity?", "Your private identity", R_ID_PRIV);
    if (!id)
        return;
    char name[256];
    snprintf(name, sizeof name, "%s", e->name);
    char *argv[] = {"pnp", "--remote-sign", name, "--identity", id, rformat == 1 ? "--remote-format" : NULL, "1", NULL};
    run_remote("signing a file (PNP Remote)", rformat == 1 ? 7 : 5, argv);
    free(id);
}

/* sends the selected files (Space), or else the file under the cursor (e) */
static void remote_send(const struct entry *e)
{
    int nsel = 0;
    for (int i = 0; i < nents; i++)
        nsel += ents[i].sel && is_plain(&ents[i]);
    char *bundle = pick_remote_file("Send with which key bundle?",
                                    "A bundle your correspondent made for you, or someone's drop bundle", R_ANYBUNDLE);
    if (!bundle)
        return;
    struct hdr bh;
    peek(bundle, &bh);
    char *id = NULL, reply[8] = "";
    int anon = -1; /* a drop bundle: 0 a new identity, kept; 1 a new one, not kept; 2 one of yours */
    if (bh.rkind == R_BUNDLE && bh.version == 2) { /* v2: a reply bundle may go in a paired package too */
        const char *rp[] = {"No reply bundle", "Include a reply bundle (keys the owner can answer you with)"};
        int r = menu("Can the owner answer?", "A reply bundle goes inside the package; you keep its private half",
                     rp, 2);
        if (r < 0 || (r == 1 && !input_line_t("Reply bundle", "Keys in it (each lets the owner send you one answer):",
                                               "Type a number from 1 to 1000, Enter to use it, Esc to cancel.", reply,
                                               sizeof reply))) {
            free(bundle);
            return;
        }
        if (r == 0)
            reply[0] = 0;
    }
    if (bh.rkind == R_DROP) {
        const char *who[] = {"A new identity for this package, kept beside it (to show later that you sent it)",
                             "A new identity for this package, not kept (nothing links you to it)",
                             "One of my identities in this folder (the owner sees its name and fingerprint)"};
        anon = menu("Sign it as whom?", "Nothing outside the encryption says who sent it; inside, a signature does",
                    who, 3);
        if (anon < 0) {
            free(bundle);
            return;
        }
        const char *rp[] = {"No reply bundle", "Include a reply bundle (keys the owner can answer you with)"};
        int r = menu("Can the owner answer?", "A reply bundle goes inside the package; you keep its private half",
                     rp, 2);
        if (r < 0 || (r == 1 && !input_line_t("Reply bundle", "Keys in it (each lets the owner send you one answer):",
                                               "Type a number from 1 to 1000, Enter to use it, Esc to cancel.", reply,
                                               sizeof reply))) {
            free(bundle);
            return;
        }
        if (r == 0)
            reply[0] = 0;
    }
    if (anon < 0 || anon == 2) {
        id = pick_remote_file("Sign it as which identity?", "Your private identity (every package is signed)",
                              R_ID_PRIV);
        if (!id) {
            free(bundle);
            return;
        }
    }
    const char *sizes[] = {"Container size: automatic (the next power of two, at least 1 MiB)",
                           "Container size: type one (the same for every file hides even the size bucket)"};
    int sc = menu("How large a package?", NULL, sizes, 2);
    char size[32] = "";
    if (sc == 1 && !input_line_t("Container size", "A size like 4M or 1G (at least 1M):",
                                 "Type a size, Enter to use it, Esc to cancel.", size, sizeof size))
        sc = -1;
    char what[PATH_MAX + 64], name[256];
    snprintf(name, sizeof name, "%s", e->name);
    if (nsel > 1)
        snprintf(what, sizeof what, "send %d files in one package with %s", nsel, bundle);
    else
        snprintf(what, sizeof what, "send %s with %s", name, bundle);
    pnp_clean(what);
    char **argv = calloc((size_t)nents + 10, sizeof *argv);
    if (argv && sc >= 0 && remote_warning_screen(what)) {
        int n = 0;
        argv[n++] = "pnp", argv[n++] = "--to", argv[n++] = bundle;
        if (id)
            argv[n++] = "--identity", argv[n++] = id;
        if (anon == 1)
            argv[n++] = "--forget-identity";
        if (reply[0])
            argv[n++] = "--reply", argv[n++] = reply;
        if (sc == 1)
            argv[n++] = "--size", argv[n++] = size;
        argv[n++] = "--";
        if (nsel) {
            for (int i = 0; i < nents; i++)
                if (ents[i].sel && is_plain(&ents[i]))
                    argv[n++] = ents[i].name;
        } else {
            argv[n++] = name;
        }
        argv[n] = NULL;
        run_remote("sending (PNP Remote)", n, argv);
        for (int i = 0; i < nents; i++)
            ents[i].sel = 0;
    }
    free(argv);
    free(bundle);
    free(id);
}

static int ask_lock(const char *what)
{
    char title[128];
    snprintf(title, sizeof title, "Lock %s with a passphrase?", what);
    const char *items[] = {"No passphrase (keep the file itself safe)",
                           "Lock it with a passphrase (asked for whenever it's used)"};
    return menu(title, "Computationally secure only: a second lock, on top of keeping the file safe", items, 2);
}

static void remote_identity(void)
{
    char name[RM_LABEL_MAX + 1] = "";
    if (!input_line_t("Make your identity", "Your name, as your correspondents will see it:",
                      "Type a name, Enter to use it, Esc to cancel.", name, sizeof name))
        return;
    int lock = ask_lock("your private identity");
    if (lock < 0)
        return;
    char *argv[6];
    int n = 0;
    argv[n++] = "pnp", argv[n++] = "--remote-identity", argv[n++] = name;
    if (rformat == 1)
        argv[n++] = "--remote-format", argv[n++] = "1";
    if (lock)
        argv[n++] = "--protect";
    argv[n] = NULL;
    run_remote("making your identity", n, argv);
}

/* the fingerprint from a second source, to compare exactly (--expect): 1 with expect filled (or left empty: compare
 * by eye), 0 to go back */
static int ask_expect(char *expect, size_t len)
{
    const char *how[] = {"Compare by eye (pnp shows the fingerprint in hex and in words)",
                         "Type or paste the fingerprint from a second source (pnp compares it exactly)"};
    int c = menu("Check the fingerprint how?",
                 "From somewhere the identity didn't come from: in person, a printed card, their profile", how, 2);
    expect[0] = 0;
    if (c == 1)
        return input_line_t("Expected fingerprint", "Its 64 hex digits, or its 20 words:",
                            "Type or paste it, Enter to use it, Esc to cancel.", expect, len);
    return c == 0;
}

static void remote_trust(void)
{
    const char *how[] = {"A public identity (.pnp-id.pub or its text) or an upgrade statement, in this folder",
                         "Paste the text of their public identity"};
    char expect[256];
    int c = menu("Trust whose identity?", "Then compare its fingerprint with its owner over another channel", how, 2);
    if (c < 0 || !ask_expect(expect, sizeof expect))
        return;
    if (c == 1) {
        remote_paste(expect);
        return;
    }
    char *pub = pick_remote_file("Trust whose identity?", "A public identity someone gave you", R_ID_ANYPUB);
    if (!pub)
        return;
    char *argv[] = {"pnp", "--trust", pub, expect[0] ? "--expect" : NULL, expect, NULL};
    run_remote("trusting an identity: compare the fingerprint, then type yes", expect[0] ? 5 : 3, argv);
    free(pub);
}

/* --upgrade-identity: a v1 identity becomes v2 (the same SLH-DSA key, a new Ed25519 one), with an upgrade statement */
static void remote_upgrade(void)
{
    char *id = pick_remote_file("Upgrade which identity to v2?", "Your private identity (v1): it keeps its key",
                                R_ID_PRIV);
    if (!id)
        return;
    const char *sure[] = {"No, go back", "Yes: make the v2 identity and the upgrade statement (the v1 files are kept "
                                         "as .v1)"};
    if (menu("Upgrade it?", "Send the upgrade statement to everyone who trusts your v1 identity", sure, 2) == 1) {
        char *argv[] = {"pnp", "--upgrade-identity", id, NULL};
        run_remote("upgrading your identity to v2", 3, argv);
    }
    free(id);
}

/* --drop-notice: the owner's signed statement of which drop bundle is current and which keys are retired */
static void remote_notice(void)
{
    char *db = pick_remote_file("A notice for which drop bundle?", "Your public drop bundle (.pnp-drop; its private "
                                "half beside it)", R_DROP);
    if (!db)
        return;
    char *id = pick_remote_file("Sign it as which identity?", "The drop bundle's owner", R_ID_PRIV);
    if (id) {
        char *argv[] = {"pnp", "--drop-notice", db, "--identity", id, "-f", NULL};
        run_remote("making a drop notice", 6, argv);
    }
    free(db);
    free(id);
}

static void remote_bundle(void)
{
    char *mine = pick_remote_file("Your identity (the bundle's owner)?", "Your private identity: it signs the bundle",
                                  R_ID_PRIV);
    if (!mine)
        return;
    char *theirs = pick_remote_file("For whom?", "Their public identity (trusted already): one bundle per person",
                                    R_ID_ANYPUB);
    char count[8] = "10", days[8] = "";
    int exp = -1, lock = -1;
    if (theirs && input_line_t("How many keys?", "Keys in the bundle (each opens one package; about 1.4 MB each):",
                               "Type a number from 1 to 1000, Enter to use it, Esc to cancel.", count, sizeof count)) {
        const char *items[] = {"Expires in one year", "Expires after a number of days you choose",
                               "Never expires (unused keys stay around indefinitely)"};
        exp = menu("When does the bundle expire?", "The sender refuses an expired bundle", items, 3);
        if (exp == 1 && !input_line_t("Expiry", "Days until it expires:", "Type a number, Enter, or Esc.", days,
                                      sizeof days))
            exp = -1;
        if (exp >= 0)
            lock = ask_lock("the private bundle");
    }
    if (lock >= 0) {
        char *argv[16];
        int n = 0;
        argv[n++] = "pnp", argv[n++] = "--remote-keygen", argv[n++] = count, argv[n++] = "--identity";
        argv[n++] = mine, argv[n++] = "--for", argv[n++] = theirs;
        if (rformat == 1)
            argv[n++] = "--remote-format", argv[n++] = "1";
        if (exp == 1)
            argv[n++] = "--expires", argv[n++] = days;
        if (exp == 2)
            argv[n++] = "--indefinite";
        if (lock)
            argv[n++] = "--protect";
        argv[n] = NULL;
        run_remote("making a key bundle", n, argv);
    }
    free(mine);
    free(theirs);
}

/* a drop bundle: keys anyone who trusts your identity can send with, one per period */
static void remote_drop_make(void)
{
    char *mine = pick_remote_file("Your identity (the drop bundle's owner)?",
                                  "Your private identity: it signs the drop bundle", R_ID_PRIV);
    if (!mine)
        return;
    char count[8] = "13", days[8] = "7", start[16], grace[8] = "7";
    grp_day_str(grp_today(0), start);
    int lock = -1;
    if (input_line_t("How many keys?", "Keys in the drop bundle (one for each period; about 1.4 MB each):",
                     "Type a number from 1 to 1000, Enter to use it, Esc to cancel.", count, sizeof count) &&
        input_line_t("Days per key", "Each key is for this many days (everyone sending in them uses it):",
                     "Type a number from 1 to 366, Enter, or Esc.", days, sizeof days) &&
        input_line_t("First day", "The first key's first day, YYYY-MM-DD:",
                     "Type a date (today's is filled in), Enter, or Esc.", start, sizeof start) &&
        input_line_t("Kept after", "Days each key's private half is kept after its days end (for late packages):",
                     "Type a number from 0 to 365, Enter, or Esc.", grace, sizeof grace))
        lock = ask_lock("the private drop bundle");
    if (lock >= 0) {
        char *argv[20];
        int n = 0;
        argv[n++] = "pnp", argv[n++] = "--remote-drop", argv[n++] = count, argv[n++] = "--identity", argv[n++] = mine;
        argv[n++] = "--days", argv[n++] = days, argv[n++] = "--grace", argv[n++] = grace;
        argv[n++] = "--start", argv[n++] = start;
        if (rformat == 1)
            argv[n++] = "--remote-format", argv[n++] = "1";
        if (lock)
            argv[n++] = "--protect";
        argv[n] = NULL;
        run_remote("making a drop bundle", n, argv);
    }
    free(mine);
}

/* destroys drop keys before their time (a compromise, or a bundle replaced) */
static void remote_retire(void)
{
    char *dk = pick_remote_file("Retire keys of which drop bundle?", "Your private drop bundle (.pnp-drop.key)",
                                R_DKEY);
    if (!dk)
        return;
    const char *which[] = {"Every key still live", "Some keys (type their numbers)"};
    int w = menu("Which keys?", "Packages sent with a retired key can never be read", which, 2);
    char nums[16] = "";
    if (w == 1 && !input_line_t("Keys to retire", "A key number, or a range like 3-7:",
                                "Type it, Enter to use it, Esc to cancel.", nums, sizeof nums))
        w = -1;
    const char *sure[] = {"No, go back", "Yes, destroy them now"};
    if (w >= 0 && menu("Destroy them?", "Their private halves are overwritten: this can't be undone", sure, 2) == 1) {
        char *argv[] = {"pnp", "--retire-drop", dk, w == 1 ? "--keys" : NULL, nums, NULL};
        run_remote("retiring drop keys", w == 1 ? 5 : 3, argv);
    }
    free(dk);
}

/* R: PNP Remote, for people who can't meet */
static void remote_screen(const struct entry *e)
{
    char send[400], fmt_item[96];
    int can_send = e && !e->dir && is_plain(e), nsel = 0;
    for (int i = 0; i < nents; i++)
        nsel += ents[i].sel && is_plain(&ents[i]);
    if (nsel > 1)
        snprintf(send, sizeof send, "Send the %d selected files in one package with a key bundle", nsel);
    else if (nsel == 1)
        can_send = 1, snprintf(send, sizeof send, "Send the selected file with a key bundle");
    else
        snprintf(send, sizeof send, can_send ? "Send %s with a key bundle (Space selects several files)"
                                             : "Send files with a key bundle (choose them in the list first)",
                 can_send ? e->name : "");
    if (nsel > 1)
        can_send = 1;
    pnp_clean(send);
    char sign[300];
    snprintf(sign, sizeof sign, can_send ? "Sign %s (a signature file beside it)" : "Sign a file (choose the file in "
                                                                                    "the list first)",
             can_send ? e->name : "");
    pnp_clean(sign);
    const char *items[] = {send, "Make my identity", "Trust someone's identity (a file, or pasted text)",
                           "Make a key bundle for someone", sign, "Write a message and sign it",
                           "Check a signed message (paste it)", "Share my public identity as text",
                           "Make a drop bundle (anyone can send to me, without saying who they are)",
                           "Retire drop keys early", "Upgrade my identity to v2 (keeps its key, makes an upgrade statement)",
                           "Make a drop notice (which drop bundle is current, which keys are retired)", fmt_item, "Back"};
    int pos = 0;
    for (;;) {
        snprintf(fmt_item, sizeof fmt_item, "What I make (identities, bundles, signatures): Remote v%d%s", rformat,
                 rformat == 2 ? " (Enter: v1, for comparison)" : " (Enter: back to v2)");
        int c = menu_at("PNP Remote: for people who can't meet",
                        "COMPUTATIONAL SECURITY only, never part of the P = NP claim. Meet first when you can.", items, 14,
                        &pos);
        if (c < 0 || c == 13)
            return;
        if (c >= 10) {
            if (c == 10)
                remote_upgrade();
            else if (c == 11)
                remote_notice();
            else
                rformat = rformat == 2 ? 1 : 2;
            continue;
        }
        if (c == 8 || c == 9) {
            if (c == 8)
                remote_drop_make();
            else
                remote_retire();
            continue;
        }
        if (c == 4 && !can_send) {
            set_status(c_yellow(), "Go back, move to the file to sign, then press R again");
            continue;
        }
        if (c == 4) {
            remote_sign_file(e);
            return;
        }
        if (c == 5)
            remote_write_sign();
        else if (c == 6)
            remote_paste(NULL);
        else if (c == 7)
            remote_share();
        if (c >= 5)
            continue;
        if (c == 0 && !can_send)
            set_status(c_yellow(), "Go back, move to the file to send, then press R again");
        else if (c == 0) {
            remote_send(e);
            return;
        } else if (c == 1)
            remote_identity();
        else if (c == 2)
            remote_trust();
        else if (c == 3)
            remote_bundle();
    }
}

/* Enter on a PNP Remote file: 1 if handled */
static int remote_file(const struct entry *e)
{
    if (!e || e->dir || !e->h.rkind)
        return 0;
    char *name = (char *)e->name;
    if (e->h.rkind == R_PKG) {
        remote_decrypt(name);
    } else if (e->h.rkind == R_RSIG || e->h.rkind == R_RTEXT) {
        char *argv[] = {"pnp", "--remote-verify", name, NULL};
        run_remote(e->h.rkind == R_RSIG ? "checking a signature" : "checking a signed message", 3, argv);
    } else if (e->h.rkind == R_ID_PUB || e->h.rkind == R_IDTEXT) {
        const char *items[] = {"Show its fingerprint", "Trust it (after comparing the fingerprint)", "Back"};
        int c = menu(name, "A public identity", items, 3);
        char *argv[] = {"pnp", c == 1 ? "--trust" : "--fingerprint", name, NULL};
        if (c == 0 || c == 1)
            run_remote(c ? "trusting an identity: compare the fingerprint, then type yes" : "fingerprint", 3, argv);
    } else if (e->h.rkind == R_UPGRADE) {
        char *argv[] = {"pnp", "--trust", name, NULL};
        run_remote("trusting an upgraded identity", 3, argv);
    } else if (e->h.rkind == R_ID_PRIV) {
        char *argv[] = {"pnp", "--fingerprint", name, NULL};
        run_remote("your identity's fingerprint", 3, argv);
    } else {
        char *argv[] = {"pnp", "--bundle-info", name, NULL};
        run_remote("key bundle", 3, argv);
    }
    return 1;
}

/* d on a container: the encrypt screen in decoy mode */
static void decoy_start(const struct entry *e)
{
    if (!e || e->h.kind != H_CT) {
        set_status(c_yellow(), "d makes a decoy key for a container: move to a .pnp file first");
        return;
    }
    if (e->h.version != 3) {
        set_status(c_yellow(), "That's in format %d: decoy keys need a container (format 3)", e->h.version);
        return;
    }
    const char *skip[1] = {e->name};
    char *f = pick_plain("A decoy key: opens to which file?", "An innocent file: the decoy key opens part of the "
                         "container to it, without changing the container", skip, 1);
    if (!f)
        return;
    memset(&dc, 0, sizeof dc);
    dc.on = 1;
    snprintf(dc.ct, sizeof dc.ct, "%s", e->name);
    snprintf(dc.innocent, sizeof dc.innocent, "%s", f);
    free(f);
    decoy_candidates(e->h.id);
    encrypt_screen(0);
    memset(&dc, 0, sizeof dc);
    refresh_all();
}

static void go(void)
{
    int nsel = 0, plain = 0, ct = 0, other = 0;
    for (int i = 0; i < nents; i++)
        nsel += ents[i].sel;
    if (!nsel && nents && remote_file(&ents[cur]))
        return;
    if (!nsel && nents && group_file(&ents[cur]))
        return;
    if (!nsel && nents && ents[cur].dir) {
        if (chdir(ents[cur].name) < 0) {
            set_status(c_red(), "can't open %s: %s", ents[cur].name, strerror(errno));
            return;
        }
        cur = top = 0;
        scan_keys();
        load_dir();
        return;
    }
    for (int i = 0; i < nents; i++) {
        if (!is_selected(&ents[i], nsel, i))
            continue;
        if (ents[i].h.kind == H_CT)
            ct++;
        else if (is_plain(&ents[i]))
            plain++;
        else
            other++;
    }
    if (other && !plain && !ct)
        set_status(c_yellow(), "That's %s: choose a file to encrypt, or a .pnp file to decrypt",
                   nents && (ents[cur].h.kind == H_KEY || ents[cur].h.kind == H_SHARE) ? "a key" : "not a regular file");
    else if (plain && ct)
        set_status(c_yellow(), "Select only files to encrypt, or only .pnp files to decrypt, not both");
    else if (other)
        set_status(c_yellow(), "The selection has keys or folders in it: select only files to encrypt or decrypt");
    else if (plain)
        encrypt_screen(nsel);
    else if (ct)
        decrypt_screen(nsel);
    if (plain || ct) {
        for (int i = 0; i < nents; i++)
            ents[i].sel = 0;
        refresh_all();
    }
}

static void up_folder(void)
{
    char here[PATH_MAX], *base;
    if (!getcwd(here, sizeof here) || strcmp(here, "/") == 0 || chdir("..") < 0)
        return;
    base = strrchr(here, '/');
    scan_keys();
    load_dir();
    cur = top = 0;
    for (int i = 0; base && i < nents; i++) /* land on the folder just left */
        if (strcmp(ents[i].name, base + 1) == 0)
            cur = i;
}

int pnp_tui(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_winch; /* no SA_RESTART: the read returns and the screen is redrawn */
    sigemptyset(&sa.sa_mask);
    sigaction(SIGWINCH, &sa, NULL);
    const char *no_color = getenv("NO_COLOR");
    color = no_color == NULL || !no_color[0];
    refresh_all();
    pnp_group_interactive();
    pnp_remote_interactive();
    pnp_remote_sweep(1); /* drop keys whose time is over (rcli.c); quietly: the screen is about to be taken over */
    term_enter();
    for (int quit = 0; !quit && !pnp_stop;) {
        draw_browser();
        int k = read_key();
        if (k != K_NONE)
            status[0] = 0;
        switch (k) {
        case K_QUIT: case 'q': quit = 1; break;
        case K_UP: case 'k': cur = cur > 0 ? cur - 1 : 0; break;
        case K_DOWN: case 'j': cur = cur < nents - 1 ? cur + 1 : cur; break;
        case K_PGUP: cur = cur > 10 ? cur - 10 : 0; break;
        case K_PGDN: cur = cur + 10 < nents ? cur + 10 : (nents ? nents - 1 : 0); break;
        case K_HOME: case 'g': cur = 0; break;
        case K_END: case 'G': cur = nents ? nents - 1 : 0; break;
        case ' ':
            if (nents && !ents[cur].dir && (is_plain(&ents[cur]) || ents[cur].h.kind == H_CT))
                ents[cur].sel = !ents[cur].sel;
            cur = cur < nents - 1 ? cur + 1 : cur;
            break;
        case K_ESC:
            for (int i = 0; i < nents; i++)
                ents[i].sel = 0;
            break;
        case K_ENTER: case K_RIGHT: go(); break;
        case K_BKSP: case K_LEFT: up_folder(); break;
        case 'c': choose_cylinder(); break;
        case 'p': groups_screen(); break;
        case 'R': remote_screen(nents ? &ents[cur] : NULL); break;
        case 's': file_actions(nents ? &ents[cur] : NULL); break;
        case 'd': decoy_start(nents ? &ents[cur] : NULL); break;
        case 'r': refresh_all(); set_status(NULL, "Looked again for drives and keys"); break;
        case '.': show_hidden = !show_hidden; load_dir(); break;
        }
    }
    term_leave();
#ifdef PNP_TEST
    const char *fds = getenv("PNP_TEST_FDS");
    if (fds) { /* test hook: what this process still has open, to catch leaked descriptors */
        FILE *f = fopen(fds, "we");
        DIR *d = opendir("/proc/self/fd");
        struct dirent *e;
        while (f && d && (e = readdir(d))) {
            char p[300], target[PATH_MAX];
            ssize_t n;
            snprintf(p, sizeof p, "/proc/self/fd/%s", e->d_name);
            if (e->d_name[0] != '.' && (n = readlink(p, target, sizeof target - 1)) > 0)
                fprintf(f, "%.*s\n", (int)n, target);
        }
        if (d)
            closedir(d);
        if (f)
            fclose(f);
    }
#endif
    free(ents);
    free(keys);
    free(scr);
    free(glist);
    ents = NULL, keys = NULL, scr = NULL, glist = NULL;
    return 0;
}
