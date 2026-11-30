/* The command line for PNP Remote (rcli.h; docs/remote.md): identities, trust, key bundles, remote packages.
 *
 * State, under $XDG_STATE_HOME/pnp (~/.local/state/pnp), folders 0700 and files 0600:
 *   identities/FINGERPRINT.pnp-id.pub   identities the user has confirmed (--trust); nothing is trusted otherwise
 *   remote/BUNDLEID                     the sender's record of the bundle's keys: one byte per key, 1 once used
 *   drops                               the private drop bundles made here (one path per line): their keys are
 *                                       destroyed when their time is over, checked at every run (pnp_remote_sweep)
 * Every remote encrypt and decrypt prints the warning (rm_warning), whatever -q says. */
#define _GNU_SOURCE
#include "rcli.h"

#include "fileio.h"
#include "group.h"
#include "keccak.h"
#include "pnp.h"
#include "remote.h"
#include "rng.h"
#include "rsign.h"
#include "sandbox.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int quiet;

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
    char msg[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    pnp_clean(msg);
    fprintf(stderr, "pnp: %s\n", msg);
}

static void note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void note(const char *fmt, ...)
{
    if (quiet)
        return;
    char msg[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    pnp_clean(msg);
    fprintf(stderr, "pnp: %s\n", msg);
}

const char *const RM_WARNING_LINES[] = {
    "WARNING: COMPUTATIONAL SECURITY MODE",
    "",
    "You are establishing confidentiality without a",
    "previously shared one-time pad.",
    "",
    "This mode relies on computational hardness",
    "assumptions that may weaken or fail as mathematics",
    "and computing capabilities advance.",
    "",
    "Its objective is to maximize the economic cost",
    "of unauthorized decryption, not to guarantee",
    "that decryption is impossible.",
    "",
    "An adversary may retain this package indefinitely",
    "and decrypt it in the future.",
    "",
    "For information-theoretic confidentiality,",
    "exchange a one-time pad securely in advance.",
    "",
    "PNP's preferred answer remains: meet first.",
    NULL,
};

void pnp_remote_warning(void)
{
    fputc('\n', stderr);
    for (int i = 0; RM_WARNING_LINES[i]; i++)
        fprintf(stderr, "  %s\n", RM_WARNING_LINES[i]);
    fputc('\n', stderr);
}

static const char *const COMMANDS[] = {"--remote-identity", "--fingerprint", "--trust", "--remote-keygen", "--to",
                                       "--bundle-info", "--remote-sign", "--remote-verify", "--export-identity",
                                       "--remote-drop", "--retire-drop", "--upgrade-identity", "--drop-notice",
                                       NULL};

int pnp_is_remote_command(int argc, char **argv)
{
    for (int i = 1; i < argc && strcmp(argv[i], "--") != 0; i++)
        for (int c = 0; COMMANDS[c]; c++)
            if (!strcmp(argv[i], COMMANDS[c]))
                return 1;
    return 0;
}

/* ---- state folders ---- */

/* $XDG_STATE_HOME/pnp/sub (or ~/.local/state/pnp/sub), created 0700 as needed; malloc'd, or NULL */
static char *state_dir(const char *sub)
{
    const char *x = getenv("XDG_STATE_HOME"), *home = getenv("HOME");
    char base[4096];
    if (x && *x)
        snprintf(base, sizeof base, "%s", x);
    else if (home && *home)
        snprintf(base, sizeof base, "%s/.local/state", home);
    else
        return NULL;
    char *p;
    if (asprintf(&p, "%s/pnp/%s", base, sub) < 0)
        return NULL;
    /* every missing level, as mkdir -p would (0700: the XDG state folder and pnp's own are private) */
    for (char *s = p + 1;; s++) {
        if (*s == '/' || !*s) {
            char c = *s;
            *s = 0;
            if (mkdir(p, 0700) < 0 && errno != EEXIST) {
                free(p);
                return NULL;
            }
            *s = c;
            if (!c)
                break;
        }
    }
    return p;
}

/* the same path without making anything (for reading: a run that never used PNP Remote leaves no trace) */
static char *state_path(const char *sub)
{
    const char *x = getenv("XDG_STATE_HOME"), *home = getenv("HOME");
    char *p;
    if (x && *x)
        return asprintf(&p, "%s/pnp/%s", x, sub) < 0 ? NULL : p;
    if (home && *home)
        return asprintf(&p, "%s/.local/state/pnp/%s", home, sub) < 0 ? NULL : p;
    return NULL;
}

static void hex(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
}

/* the trusted identity with fingerprint fp, into id: 0, or -1 if it isn't trusted (or unreadable). A v1
 * fingerprint also finds a trusted v2 identity with the same SLH-DSA key (a v1 bundle made for a v2 identity, or
 * an upgraded one), given back as its v1 self. */
static int trusted(const uint8_t fp[RM_FP_LEN], struct rm_id *id)
{
    char h[2 * RM_FP_LEN + 1], err[512], *dir = state_dir("identities"), *path = NULL;
    int ret = -1;
    hex(fp, RM_FP_LEN, h);
    if (dir && asprintf(&path, "%s/%s.pnp-id.pub", dir, h) >= 0 && rm_id_read(id, path, NULL, err, sizeof err) == 0) {
        uint8_t got[RM_FP_LEN];
        rm_id_fp(id, got);
        ret = memcmp(got, fp, RM_FP_LEN) ? -1 : 0;
    }
    DIR *dp = ret < 0 && dir ? opendir(dir) : NULL;
    struct dirent *e;
    while (dp && ret < 0 && (e = readdir(dp))) {
        char *q = NULL;
        uint8_t got[RM_FP_LEN];
        if (e->d_name[0] != '.' && asprintf(&q, "%s/%s", dir, e->d_name) >= 0 &&
            rm_id_read(id, q, NULL, err, sizeof err) == 0 && id->ver == 2) {
            rm_fingerprint(id->pk, got);
            if (!memcmp(got, fp, RM_FP_LEN)) {
                id->ver = 1;
                memset(id->ed_pk, 0, sizeof id->ed_pk);
                ret = 0;
            }
        }
        free(q);
    }
    if (dp)
        closedir(dp);
    free(dir);
    free(path);
    return ret;
}

/* A trusted identity with this name but another key (the obvious impersonation: a second "Jane Reporter"): 1 with
 * its fingerprint in other, else 0. An upgraded identity's v1 and v2 files share their SLH-DSA key: the same person,
 * never a warning. */
static int same_name(const char *label, const uint8_t pk[PNP_SLH_PK], uint8_t other[RM_FP_LEN])
{
    char *dir = state_path("identities"), err[512];
    DIR *dp = dir ? opendir(dir) : NULL;
    struct dirent *e;
    int found = 0;
    while (dp && !found && (e = readdir(dp))) {
        char *path = NULL;
        struct rm_id t;
        if (e->d_name[0] == '.' || asprintf(&path, "%s/%s", dir, e->d_name) < 0)
            continue;
        if (rm_id_read(&t, path, NULL, err, sizeof err) == 0 && !strcmp(t.label, label) &&
            memcmp(t.pk, pk, PNP_SLH_PK)) {
            rm_id_fp(&t, other);
            found = 1;
        }
        free(path);
    }
    if (dp)
        closedir(dp);
    free(dir);
    return found;
}

/* says loudly when a name matches a trusted identity's and the key doesn't (what: "this identity", "this bundle's
 * owner"...); fp: the one shown */
static void warn_same_name(const char *label, const uint8_t pk[PNP_SLH_PK], const uint8_t fp[RM_FP_LEN],
                           const char *what)
{
    uint8_t other[RM_FP_LEN];
    char fa[80], fb[80], l[RM_LABEL_MAX + 1];
    if (!same_name(label, pk, other))
        return;
    rm_fp_str(other, fa);
    rm_fp_str(fp, fb);
    snprintf(l, sizeof l, "%s", label);
    pnp_clean(l);
    fprintf(stderr, "\npnp: WARNING: %s is named \"%s\", like an identity you already trust, but it isn't that "
                    "identity:\n  the one you trust: %s\n  this one:         %s\nAnyone can pick any name: this may "
                    "be someone pretending to be them. Don't go on unless you have checked this fingerprint with "
                    "them.\n\n", what, l, fa, fb);
}

/* a file name part from a label: letters, digits, ".", "_" and "-" kept, the rest "_" */
static void name_part(const char *label, char *out, size_t len)
{
    size_t i = 0;
    for (; label[i] && i + 1 < len; i++) {
        char c = label[i];
        out[i] = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                         c == '-'
                     ? c
                     : '_';
    }
    out[i] = 0;
}

static char *join(const char *dir, const char *name)
{
    char *p;
    if (!dir)
        return strdup(name);
    return asprintf(&p, "%s/%s", dir, name) < 0 ? NULL : p;
}

static int interactive; /* called by the interactive mode: no fence (it keeps browsing afterwards) */

void pnp_remote_interactive(void) { interactive = 1; }

/* the Landlock fence: file access only beneath the folders given, the state folder and the current one */
static void fence(const char *const *paths, int n)
{
    if (interactive)
        return;
    char *dirs[16], *state = state_dir("");
    int nd = 0;
    for (int i = 0; i < n && nd < 13; i++)
        if (paths[i])
            dirs[nd++] = pnp_dir_of(paths[i]);
    if (state)
        dirs[nd++] = state;
    dirs[nd++] = (char *)".";
    pnp_sandbox_dirs(dirs, nd);
    for (int i = 0; i < nd - 1; i++)
        free(dirs[i]);
#ifdef PNP_TEST
    /* test hook: what the fence lets through (as gcli.c's) */
    const char *probe = getenv("PNP_TEST_PROBE");
    if (probe) {
        int fd = open(probe, O_RDONLY | O_CLOEXEC);
        fprintf(stderr, "probe read %s: %s\n", probe, fd >= 0 ? "allowed" : strerror(errno));
        if (fd >= 0)
            close(fd);
        char made[4096];
        snprintf(made, sizeof made, "%s.made", probe);
        fd = open(made, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        fprintf(stderr, "probe create: %s\n", fd >= 0 ? "allowed" : strerror(errno));
        if (fd >= 0)
            close(fd);
    }
#endif
}

struct ropts {
    const char *identity, *forwho, *out, *passfile;
    int force, verbose, indefinite, expires_set, text;
    long expires_days;
    uint64_t size;
    struct protect_opts po;
    /* drop bundles */
    int days_set, start_set, grace_set, forget;
    long days, grace, reply, keys_from, keys_to;
    int32_t start;
    /* Remote v2 */
    int format, card;     /* format: 1 or 2 (--remote-format; 0: not given, v2) */
    const char *expect[8]; /* --expect: fingerprints from other sources, each must match */
    int nexpect;
    const char *notice;   /* --notice: a drop notice */
};

/* the version to write: 2 unless --remote-format 1 */
static int fmt(const struct ropts *o) { return o->format == 1 ? 1 : 2; }

static const char *g_passfile;

/* rm_id_read's unlock: the passphrase for a protected private identity */
static int unlock_id(const struct pnp_protect *pp, uint8_t key[32], char *err, size_t errlen)
{
    if (pnp_protect_open(pp, key, g_passfile, "the private identity") < 0) {
        snprintf(err, errlen, "the private identity stays locked");
        return -1;
    }
    return 0;
}

static int read_id(struct rm_id *id, const char *path, int need_private)
{
    char err[1024];
    if (rm_id_read(id, path, unlock_id, err, sizeof err) < 0) {
        say("%s", err);
        return -1;
    }
    if (need_private && !id->has_sk) {
        say("%s is a public identity; this needs your private one (NAME.pnp-id)", path);
        return -1;
    }
    return 0;
}

/* ---- the commands ---- */

static int cmd_identity(const char *name, const struct ropts *o)
{
    char err[1024], part[RM_LABEL_MAX + 1], file[RM_LABEL_MAX + 16];
    struct rm_id id;
    struct pnp_rng rng;
    struct pnp_protect pp;
    uint8_t key[32];
    int ret = 1;
    name_part(name, part, sizeof part);
    snprintf(file, sizeof file, "%s.pnp-id", part);
    char *priv = join(o->out, file), *pub = NULL;
    if (!priv || asprintf(&pub, "%s.pub", priv) < 0)
        goto out0;
    if (pnp_rng_start(&rng, o->verbose, "identity key") < 0)
        goto out0;
    if (rm_id_new(&id, name, fmt(o), &rng, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    if (o->po.on && pnp_protect_make(&pp, key, &o->po, "the private identity") < 0)
        goto out;
    if (rm_id_write_priv(&id, priv, o->po.on ? &pp : NULL, key, o->force, err, sizeof err) < 0 ||
        rm_id_write_pub(&id, pub, o->force, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    uint8_t fp[RM_FP_LEN];
    char fps[80], words[RS_WORDS_MAX];
    rm_id_fp(&id, fp);
    rm_fp_str(fp, fps);
    rs_fp_words(fp, words);
    printf("%s\n%s\n", fps, words);
    fflush(stdout);
    note("made %s (keep it private%s) and %s (give it to your correspondents): a Remote v%d identity", priv,
         o->po.on ? ", locked with your passphrase" : "", pub, id.ver);
    note("its fingerprint (above, in hex and in words: the same 256 bits twice): read it to each correspondent over "
         "another channel, or carry the .pub file to them on a pad (pnp FILE) at a meeting, so they can check it "
         "before trusting it");
    ret = 0;
out:
    pnp_rng_close(&rng);
out0:
    explicit_bzero(&id, sizeof id);
    explicit_bzero(key, sizeof key);
    free(priv);
    free(pub);
    return ret;
}

/* a fingerprint as pnp always shows it: hex and words, with its version */
static void print_fp(const char *what, const char *label, int ver, const uint8_t fp[RM_FP_LEN])
{
    char fps[80], words[RS_WORDS_MAX];
    rm_fp_str(fp, fps);
    rs_fp_words(fp, words);
    printf("%s %s (v%d fingerprint): %s\nin words: %s\n", what, label, ver, fps, words);
}

/* --card: the block an owner publishes (under a column, on a profile), four groups of hex or words a line */
static void print_card(const char *label, int ver, const uint8_t fp[RM_FP_LEN])
{
    char fps[80], words[RS_WORDS_MAX], l[RM_LABEL_MAX + 1];
    snprintf(l, sizeof l, "%s", label);
    pnp_clean(l);
    rm_fp_str(fp, fps);
    rs_fp_words(fp, words);
    printf("PNP Remote identity: %s\nFingerprint (v%d):\n  %.39s\n  %.39s\nIn words:\n", l, ver, fps, fps + 40);
    int k = 0;
    for (char *w = strtok(words, " "); w; w = strtok(NULL, " "), k++) /* four words a line */
        printf("%s%s%s", k % 4 ? " " : "  ", w, k % 4 == 3 ? "\n" : "");
}

/* ---- reading text: a file, or standard input ("-") up to the line that ends the text form ---- */

/* the whole of path (at most max bytes), or with "-" standard input read a byte at a time up to the line end_line
 * (so whatever follows, such as the "yes" --trust asks for, stays unread); malloc'd and NUL-terminated, or NULL
 * after saying why */
static char *read_text(const char *path, const char *end_line, size_t max, size_t *len)
{
    int fd = strcmp(path, "-") ? open(path, O_RDONLY | O_CLOEXEC) : STDIN_FILENO;
    if (fd < 0) {
        say("can't open %s: %s", path, strerror(errno));
        return NULL;
    }
    size_t n = 0, cap = 4096, line = 0; /* line: where the current line starts */
    char *b = malloc(cap);
    int ok = b != NULL, by_byte = fd == STDIN_FILENO;
    while (ok) {
        if (n + 65536 + 1 > cap) {
            char *q = realloc(b, cap * 2 + 65536);
            if (!q) {
                ok = 0;
                break;
            }
            b = q, cap = cap * 2 + 65536;
        }
        ssize_t r = read(fd, b + n, by_byte ? 1 : 65536);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            say("can't read %s: %s", path, strerror(errno));
            ok = 0;
            break;
        }
        if (r == 0)
            break;
        n += (size_t)r;
        if (n > max) {
            say("%s is too long (more than %zu bytes)", strcmp(path, "-") ? path : "the input", max);
            ok = 0;
            break;
        }
        if (by_byte && b[n - 1] == '\n') {
            size_t e = n - 1;
            while (e > line && (b[e - 1] == ' ' || b[e - 1] == '\t' || b[e - 1] == '\r'))
                e--;
            if (end_line && e - line == strlen(end_line) && !memcmp(b + line, end_line, e - line))
                break;
            line = n;
        }
    }
    if (fd != STDIN_FILENO)
        close(fd);
    if (!ok) {
        free(b);
        return NULL;
    }
    b[n] = 0;
    *len = n;
    return b;
}

/* a public identity from a .pnp-id(.pub) file, from its text form in a file, or pasted ("-"): 0, or -1 after
 * saying why. A private identity file is read too (the caller decides); its text form doesn't exist. */
static int load_identity(const char *path, struct rm_id *id)
{
    char err[1024], err2[1024];
    if (strcmp(path, "-") && rm_id_read(id, path, NULL, err, sizeof err) == 0)
        return 0;
    size_t n;
    char *t = read_text(path, RS_END_ID, 1 << 16, &n);
    if (!t)
        return -1;
    int r = rs_text_kind(t, n) == RS_T_ID || !strcmp(path, "-") ? rs_dearmor_id(t, n, id, err2, sizeof err2) : -1;
    if (r < 0)
        say("%s", rs_text_kind(t, n) == RS_T_ID || !strcmp(path, "-") ? err2 : err);
    free(t);
    return r;
}

static int cmd_fingerprint(const char *path, const struct ropts *o)
{
    char err[1024];
    struct rm_id id;
    struct rm_bundle b;
    uint8_t fp[RM_FP_LEN];
    if (strcmp(path, "-") && rm_bundle_read(path, &b, err, sizeof err) == 0) {
        if (b.ver == 2)
            rm_fingerprint2(b.owner_pk, b.owner_ed, fp);
        else
            rm_fingerprint(b.owner_pk, fp);
        if (o->card)
            print_card(b.owner_label, b.ver, fp);
        else
            print_fp("bundle owned by", b.owner_label, b.ver, fp);
        return 0;
    }
    if (load_identity(path, &id) < 0)
        return 1;
    rm_id_fp(&id, fp);
    if (o->card)
        print_card(id.label, id.ver, fp);
    else
        print_fp("identity", id.label, id.ver, fp);
    explicit_bzero(&id, sizeof id);
    return 0;
}

static int trust_id(struct rm_id *idp, const char *const *expect, int nexpect);
static int keep_trusted(const struct rm_id *id);

/* an upgrade statement (NAME.pnp-id-upgrade): its v2 identity is trusted without a new fingerprint check only when
 * the v1 identity that signed it is trusted already (and shares its SLH-DSA key, which reading it checks); otherwise
 * it's an ordinary new identity. 1 if path isn't one (caller goes on), else an exit status. */
static int trust_upgrade(const char *path, const struct ropts *o)
{
    uint8_t b[RM_UPGRADE_LEN + 1], fp1[RM_FP_LEN], fp2[RM_FP_LEN];
    char err[1024], f1[80], f2[80], words[RS_WORDS_MAX], label[RM_LABEL_MAX + 1];
    struct rm_id v1, v2, t;
    int fd = strcmp(path, "-") ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0)
        return -1;
    ssize_t n = pread(fd, b, sizeof b, 0);
    close(fd);
    if (n < RM_MAGIC_LEN || memcmp(b, RM_MAGIC_UPGRADE, RM_MAGIC_LEN))
        return -1;
    if (rm_upgrade_read(b, (size_t)n, &v1, &v2, err, sizeof err) < 0) {
        say("%s: %s", path, err);
        return 1;
    }
    rm_id_fp(&v1, fp1);
    rm_id_fp(&v2, fp2);
    rm_fp_str(fp1, f1), rm_fp_str(fp2, f2), rs_fp_words(fp2, words);
    snprintf(label, sizeof label, "%s", v2.label);
    pnp_clean(label);
    if (trusted(fp1, &t) < 0) {
        note("%s is an upgrade statement from a v1 identity you don't trust (%s): its v2 identity is checked like "
             "any new one", path, f1);
        return trust_id(&v2, o->expect, o->nexpect);
    }
    fprintf(stderr, "Upgrade statement: %s\n  v1 fingerprint (trusted): %s\n  v2 fingerprint: %s\n  in words: %s\n",
            label, f1, f2, words);
    if (keep_trusted(&v2) < 0)
        return 1;
    note("trusted %s's v2 identity: the upgrade is signed by the v1 identity you already trust (the same SLH-DSA "
         "key) and by its new Ed25519 key, so no new fingerprint check is needed. The trust carried over is exactly "
         "as strong as that v1 key.", label);
    return 0;
}

static int cmd_trust(const char *path, const struct ropts *o)
{
    struct rm_id id;
    int r = trust_upgrade(path, o);
    if (r >= 0)
        return r;
    if (load_identity(path, &id) < 0)
        return 1;
    return trust_id(&id, o->expect, o->nexpect);
}

/* writes id into the trusted identities: 0, or -1 after saying why */
static int keep_trusted(const struct rm_id *id)
{
    char err[1024] = "", h[2 * RM_FP_LEN + 1], *dir = state_dir("identities"), *dest = NULL;
    uint8_t fp[RM_FP_LEN];
    int ret = -1;
    rm_id_fp(id, fp);
    hex(fp, RM_FP_LEN, h);
    if (!dir || asprintf(&dest, "%s/%s.pnp-id.pub", dir, h) < 0)
        say("can't make pnp's state folder (~/.local/state/pnp)");
    else if (rm_id_write_pub(id, dest, 1, err, sizeof err) < 0 || chmod(dest, 0600) < 0)
        say("%s", err[0] ? err : strerror(errno));
    else
        ret = 0;
    free(dir);
    free(dest);
    return ret;
}

/* shows the identity's fingerprint (hex and words), compares it with each expect exactly, and keeps it as trusted
 * after a typed yes. Exit status. */
static int trust_id(struct rm_id *idp, const char *const *expect, int nexpect)
{
    char err[1024], fps[80], words[RS_WORDS_MAX], line[64];
    struct rm_id id = *idp;
    explicit_bzero(idp, sizeof *idp);
    if (id.has_sk) {
        say("that's a private identity: trust the public one (.pnp-id.pub, or its text from pnp --export-identity)");
        explicit_bzero(&id, sizeof id);
        return 1;
    }
    uint8_t fp[RM_FP_LEN];
    rm_id_fp(&id, fp);
    rm_fp_str(fp, fps);
    rs_fp_words(fp, words);
    char label[RM_LABEL_MAX + 1];
    snprintf(label, sizeof label, "%s", id.label);
    pnp_clean(label);
    fprintf(stderr, "Identity: %s (Remote v%d)\nFingerprint: %s\nIn words:    %s\n\n", label, id.ver, fps, words);
    for (int i = 0; i < nexpect; i++) { /* exact comparisons first: one difference refuses */
        uint8_t want[RM_FP_LEN];
        if (rs_fp_parse(expect[i], want, err, sizeof err) < 0) {
            say("--expect %d: %s (nothing changed)", i + 1, err);
            return 1;
        }
        if (memcmp(want, fp, RM_FP_LEN)) {
            say("the fingerprint given with --expect (%d of %d) doesn't match this identity's: NOT trusted (nothing "
                "changed). Someone may have replaced the identity, or the fingerprint was copied wrong.", i + 1,
                nexpect);
            return 1;
        }
    }
    warn_same_name(id.label, id.pk, fp, "this identity");
    if (nexpect)
        fprintf(stderr, "It matches the fingerprint%s you gave with --expect, exactly. Type yes to trust it: ",
                nexpect > 1 ? "s" : "");
    else
        fprintf(stderr, "Compare this fingerprint with the one %s gave you over another channel (in person, by phone, "
                        "or\non a pad from a meeting), in hex or in words. Type yes only if every group matches: ",
                label);
    fflush(stderr);
    /* one line, a byte at a time: stdio would read ahead and swallow keys meant for the interactive mode */
    size_t ln = 0;
    for (char ch; ln + 1 < sizeof line;) {
        ssize_t r = read(STDIN_FILENO, &ch, 1);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0 || ch == '\n' || ch == '\r')
            break;
        line[ln++] = ch;
    }
    line[ln] = 0;
    if (strcmp(line, "yes") != 0) {
        say("not trusted (nothing changed)");
        return 1;
    }
    if (keep_trusted(&id) < 0)
        return 1;
    note("trusted %s", label);
    return 0;
}

static void keygen_progress(uint32_t done, uint32_t n)
{
    if (quiet || !isatty(STDERR_FILENO))
        return;
    if (1)
        fprintf(stderr, "\rpnp: key set %u of %u made", done, n), fflush(stderr);
    if (done == n)
        fputc('\n', stderr);
}

static int cmd_keygen(long count, const struct ropts *o)
{
    char err[1024];
    struct rm_id owner, forid, check;
    struct pnp_rng rng;
    struct pnp_protect pp;
    uint8_t key[32], for_fp[RM_FP_LEN];
    int ret = 1, rng_open = 0;
    char *pub = NULL, *priv = NULL;
    memset(&owner, 0, sizeof owner);
    if (!o->identity || !o->forwho) {
        say("--remote-keygen needs --identity YOUR.pnp-id and --for THEIR.pnp-id.pub (one bundle per "
            "correspondent)");
        return 2;
    }
    if (load_identity(o->forwho, &forid) < 0) /* a .pnp-id.pub file or its text form */
        return 1;
    rm_id_fp(&forid, for_fp);
    if (trusted(for_fp, &check) < 0) {
        say("%s isn't trusted yet: check its fingerprint with its owner, then run pnp --trust %s", o->forwho, o->forwho);
        return 1;
    }
    int ver = fmt(o);
    if (ver == 2 && forid.ver != 2) {
        say("%s is a v1 identity: a v2 bundle is made for a v2 identity. Ask them to run pnp --upgrade-identity and "
            "send you the upgrade statement, or make a v1 bundle with --remote-format 1", o->forwho);
        return 1;
    }
    if (ver == 1)
        rm_fingerprint(forid.pk, for_fp); /* a v1 bundle names the v1 fingerprint of their SLH-DSA key */
    if (read_id(&owner, o->identity, 1) < 0)
        goto out;
    if (ver == 2 && owner.ver != 2) {
        say("%s is a v1 identity: a v2 bundle is signed by a v2 identity. Run pnp --upgrade-identity %s first, or "
            "make a v1 bundle with --remote-format 1", o->identity, o->identity);
        goto out;
    }
    int32_t today = grp_today(0);
    int32_t expires = o->indefinite ? 0 : today + (int32_t)(o->expires_set ? o->expires_days : 365);
    /* names: OWNER-for-THEM-IDPREFIX.pnp-bundle(.key); the ID isn't known until made, so a random tag stands in */
    char op[RM_LABEL_MAX + 1], fpn[RM_LABEL_MAX + 1], file[3 * RM_LABEL_MAX], tag[9];
    uint8_t t[4];
    if (pnp_rng_start(&rng, o->verbose, "key bundle") < 0)
        goto out;
    rng_open = 1;
    if (pnp_rng_fill(&rng, t, sizeof t, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    hex(t, sizeof t, tag);
    name_part(owner.label, op, sizeof op);
    name_part(forid.label, fpn, sizeof fpn);
    snprintf(file, sizeof file, "%s-for-%s-%s.pnp-bundle", op, fpn, tag);
    pub = join(o->out, file);
    if (!pub || asprintf(&priv, "%s.key", pub) < 0)
        goto out;
    if (o->po.on && pnp_protect_make(&pp, key, &o->po, "the private bundle") < 0)
        goto out;
    note("making %ld key sets (Classic McEliece 8192128 + FrodoKEM-1344 + ML-KEM-1024%s each; about 1.4 MB and a "
         "second or two per key)...", count, ver == 2 ? " + X25519" : "");
    if (rm_bundle_make(ver, pub, priv, &owner, for_fp, (uint32_t)count, expires, o->po.on ? &pp : NULL, key, o->force,
                       &rng, keygen_progress, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    char day[16];
    grp_day_str(expires, day);
    note("made %s (send it to %s) and %s (keep it: it opens what they send): Remote v%d", pub, forid.label, priv, ver);
    note("%ld keys, each opens one package; valid %s", count, expires ? day : "with no expiry date");
    if (!expires)
        note("note: a bundle with no expiry keeps unused keys around indefinitely (harvest-and-wait has longer)");
    ret = 0;
out:
    if (rng_open)
        pnp_rng_close(&rng);
    explicit_bzero(&owner, sizeof owner);
    explicit_bzero(key, sizeof key);
    free(pub);
    free(priv);
    return ret;
}

/* ---- drop bundles ---- */

/* remembers a private drop bundle (its absolute path) so its keys are destroyed on time; -1 after saying why */
static int drop_register(const char *priv)
{
    char *dir = state_dir(""), *reg = NULL, *abs = realpath(priv, NULL), *line = NULL;
    int ret = -1, fd = -1;
    if (!dir || !abs || asprintf(&reg, "%sdrops", dir) < 0 || asprintf(&line, "%s\n", abs) < 0 ||
        strchr(abs, '\n')) {
        say("can't record %s in pnp's state folder: destroy its keys yourself with pnp --retire-drop", priv);
        goto out;
    }
    fd = open(reg, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0 || pnp_write_all(fd, line, strlen(line)) < 0 || fsync(fd) < 0) {
        say("can't record %s in %s (%s): destroy its keys yourself with pnp --retire-drop", priv, reg,
            strerror(errno));
        goto out;
    }
    ret = 0;
out:
    if (fd >= 0)
        close(fd);
    free(dir);
    free(reg);
    free(abs);
    free(line);
    return ret;
}

void pnp_remote_sweep(int q)
{
    char *reg = state_path("drops");
    int fd = reg ? open(reg, O_RDONLY | O_CLOEXEC) : -1;
    free(reg);
    if (fd < 0)
        return; /* no drop bundles made here */
    char *buf = malloc(1 << 20);
    ssize_t n = buf ? read(fd, buf, (1 << 20) - 1) : -1;
    close(fd);
    if (n <= 0) {
        free(buf);
        return;
    }
    buf[n] = 0;
    int32_t today = grp_today(0);
    for (char *line = buf, *nl; *line; line = nl + 1) {
        nl = strchr(line, '\n');
        if (!nl)
            break;
        *nl = 0;
        char err[1024];
        if (!*line || access(line, F_OK) < 0) /* moved, deleted, or on a drive that isn't here: next time */
            continue;
        int d = rm_drop_sweep(line, today, err, sizeof err);
        if (d < 0)
            say("warning: couldn't check the drop keys in %s: %s", line, err);
        else if (d > 0 && !q)
            say("destroyed %d drop key%s in %s: %s time was over", d, d == 1 ? "" : "s", line,
                d == 1 ? "its" : "their");
    }
    free(buf);
}

static int cmd_drop(long count, const struct ropts *o)
{
    char err[1024];
    struct rm_id owner;
    struct pnp_rng rng;
    struct pnp_protect pp;
    uint8_t key[32], t[4];
    int ret = 1, rng_open = 0;
    char *pub = NULL, *priv = NULL;
    memset(&owner, 0, sizeof owner);
    if (!o->identity) {
        say("--remote-drop needs --identity YOUR.pnp-id (it signs the drop bundle)");
        return 2;
    }
    if (read_id(&owner, o->identity, 1) < 0)
        goto out;
    int ver = fmt(o);
    if (ver == 2 && owner.ver != 2) {
        say("%s is a v1 identity: a v2 drop bundle is signed by a v2 identity. Run pnp --upgrade-identity %s first, "
            "or make a v1 drop bundle with --remote-format 1", o->identity, o->identity);
        goto out;
    }
    int32_t start = o->start_set ? o->start : grp_today(0);
    uint32_t days = o->days_set ? (uint32_t)o->days : 7, grace = o->grace_set ? (uint32_t)o->grace : 7;
    {
        int32_t f0, l0;
        rm_drop_window(start, days, (uint32_t)count - 1, &f0, &l0);
        if (l0 + (int32_t)grace < grp_today(0)) {
            say("--start: every key's time would already be over (days and grace past); choose a later start");
            goto out;
        }
    }
    char op[RM_LABEL_MAX + 1], file[2 * RM_LABEL_MAX], tag[9], day[16], day2[16];
    if (pnp_rng_start(&rng, o->verbose, "drop bundle") < 0)
        goto out;
    rng_open = 1;
    if (pnp_rng_fill(&rng, t, sizeof t, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    hex(t, sizeof t, tag);
    name_part(owner.label, op, sizeof op);
    grp_day_str(start, day);
    snprintf(file, sizeof file, "%s-drop-%s-%s.pnp-drop", op, day, tag);
    pub = join(o->out, file);
    if (!pub || asprintf(&priv, "%s.key", pub) < 0)
        goto out;
    if (o->po.on && pnp_protect_make(&pp, key, &o->po, "the private drop bundle") < 0)
        goto out;
    note("making %ld drop keys (Classic McEliece 8192128 + FrodoKEM-1344 + ML-KEM-1024%s each; about 1.4 MB and a "
         "second or two per key)...", count, ver == 2 ? " + X25519" : "");
    if (rm_drop_make(ver, pub, priv, &owner, (uint32_t)count, start, days, grace, o->po.on ? &pp : NULL, key, o->force,
                     &rng, keygen_progress, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    drop_register(priv);
    int32_t first, last;
    rm_drop_window(start, days, (uint32_t)count - 1, &first, &last);
    grp_day_str(last, day2);
    note("made %s (publish it: whoever trusts your identity can send you files with it without telling you who "
         "they are) and %s (keep it: it opens what they send)", pub, priv);
    note("%ld keys of %u day%s each, %s to %s; each key's private half is destroyed %u day%s after its days end",
         count, days, days == 1 ? "" : "s", day, day2, grace, grace == 1 ? "" : "s");
    note("note: everyone sending in a key's days uses that same key, so whoever takes %s before a key is destroyed "
         "can read everything sent with it (no forward secrecy within a key's lifetime)", priv);
    uint32_t over = 0; /* a --start in the past: keys whose time is already over */
    for (uint32_t i = 0; i < (uint32_t)count; i++) {
        rm_drop_window(start, days, i, &first, &last);
        over += last + (int32_t)grace < grp_today(0);
    }
    if (over)
        say("note: the first %u key%s' time is already over (their days and %u days of grace have passed): pnp "
            "destroys them at its next run. A later --start avoids making them", over, over == 1 ? "" : "s", grace);
    ret = 0;
out:
    if (rng_open)
        pnp_rng_close(&rng);
    explicit_bzero(&owner, sizeof owner);
    explicit_bzero(key, sizeof key);
    free(pub);
    free(priv);
    return ret;
}

static int cmd_retire(const char *path, const struct ropts *o)
{
    char err[1024];
    struct rm_bkey k;
    uint8_t states[RM_MAX_KEYS];
    if (rm_bkey_read(path, &k, states, sizeof states, err, sizeof err) < 0) {
        say("%s", err);
        return 1;
    }
    if (!k.drop) {
        say("%s isn't a private drop bundle (a paired bundle's keys are destroyed as they're used)", path);
        return 1;
    }
    long from = o->keys_from ? o->keys_from : 1, to = o->keys_to ? o->keys_to : (long)k.count;
    if (to > (long)k.count) {
        say("this drop bundle has %u keys", k.count);
        return 2;
    }
    int n = 0;
    for (long i = from - 1; i < to; i++) {
        if (states[i])
            continue;
        if (rm_bkey_destroy(path, &k, (uint32_t)i, err, sizeof err) < 0) {
            say("%s", err);
            return 1;
        }
        n++;
    }
    if (n)
        note("destroyed %d drop key%s (%ld to %ld) in %s: packages sent with %s can no longer be read", n,
             n == 1 ? "" : "s", from, to, path, n == 1 ? "it" : "them");
    else
        note("keys %ld to %ld of %s were already destroyed", from, to, path);
    size_t pl = strlen(path); /* the public drop bundle: the private one's name without ".key" */
    int pub_len = pl > 4 && !strcmp(path + pl - 4, ".key") ? (int)(pl - 4) : (int)pl;
    note("senders still have the public drop bundle: publish a new drop notice (pnp --drop-notice %.*s --identity "
         "YOUR.pnp-id -f), which pnp --to checks, so that it refuses the retired keys", pub_len, path);
    return 0;
}

/* the sender's record for bundle b: picks and marks the lowest unused key (fsynced before anything is written);
 * -1 after saying why */
static int take_key(const struct rm_bundle *b, uint32_t *idx)
{
    char h[2 * RM_ID_LEN + 1], *dir = state_dir("remote"), *path = NULL;
    uint8_t used[RM_MAX_KEYS];
    int ret = -1, fd = -1;
    hex(b->id, RM_ID_LEN, h);
    if (!dir || asprintf(&path, "%s/%s", dir, h) < 0) {
        say("can't make pnp's state folder (~/.local/state/pnp)");
        goto out;
    }
    fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    memset(used, 0, sizeof used);
    if (fd < 0 || read(fd, used, b->count) < 0) {
        say("can't open %s: %s", path, strerror(errno));
        goto out;
    }
    uint32_t i = 0;
    while (i < b->count && used[i])
        i++;
    if (i == b->count) {
        say("every key of this bundle has been used (%u packages sent): ask %s for a new bundle", b->count,
            b->owner_label);
        goto out;
    }
    uint8_t one = 1;
    if (pwrite(fd, &one, 1, (off_t)i) != 1 || fsync(fd) < 0) {
        say("can't record the key as used in %s: %s", path, strerror(errno));
        goto out;
    }
    *idx = i;
    if (b->count - i - 1 <= b->count / 10)
        note("this bundle has %u key%s left after this one", b->count - i - 1, b->count - i - 1 == 1 ? "" : "s");
    ret = 0;
out:
    if (fd >= 0)
        close(fd);
    free(dir);
    free(path);
    return ret;
}

/* ---- drop notices: the owner's signed, dated statement of which drop bundle is current and which of its keys
 * were retired early. A signed message (text) whose body pnp also reads:
 *   PNP drop notice
 *   Owner: LABEL
 *   Fingerprint: the owner's fingerprint
 *   Drop bundle: its ID (32 hex digits)
 *   SHA3-256: of the public drop bundle file
 *   Keys: N, D days each, FIRST to LAST
 *   Retired early: none, or key numbers and ranges ("3, 5-7")
 * Reading rebuilds the body from the bundle and the retired keys it names, and refuses it unless every line
 * matches. ---- */

static const char NOTICE_HEAD[] = "PNP drop notice";
#define NOTICE_MAX (128 * 1024) /* the signature block alone is 40 KB of base64 */

static int sha3_256_file(const char *path, uint8_t out[32])
{
    struct pnp_keccak s;
    uint8_t *buf = malloc(1 << 20);
    int fd = open(path, O_RDONLY | O_CLOEXEC), ret = -1;
    pnp_keccak_init(&s, PNP_SHA3_256_RATE, 0x06);
    for (ssize_t r; buf && fd >= 0;) {
        r = read(fd, buf, 1 << 20);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            break;
        if (r == 0) {
            pnp_keccak_squeeze(&s, out, 32);
            ret = 0;
            break;
        }
        pnp_keccak_absorb(&s, buf, (size_t)r);
    }
    if (fd >= 0)
        close(fd);
    free(buf);
    return ret;
}

/* the body for bundle b (at path) with these keys retired early (retired[i] for key i + 1); malloc'd, or NULL */
static char *notice_body(const char *path, const struct rm_bundle *b, const uint8_t *retired)
{
    uint8_t fp[RM_FP_LEN], sha[32];
    char fps[80], idh[2 * RM_ID_LEN + 1], shah[65], d1[16], d2[16], list[8192] = "", label[RM_LABEL_MAX + 1];
    int32_t first, last;
    if (sha3_256_file(path, sha) < 0)
        return NULL;
    if (b->ver == 2)
        rm_fingerprint2(b->owner_pk, b->owner_ed, fp);
    else
        rm_fingerprint(b->owner_pk, fp);
    rm_fp_str(fp, fps);
    hex(b->id, RM_ID_LEN, idh);
    hex(sha, 32, shah);
    rm_drop_window(b->start, b->days, b->count - 1, &first, &last);
    grp_day_str(b->start, d1), grp_day_str(last, d2);
    snprintf(label, sizeof label, "%s", b->owner_label);
    pnp_clean(label);
    for (uint32_t i = 0; i < b->count; i++) { /* runs of retired keys: "3, 5-7" */
        if (!retired[i])
            continue;
        uint32_t j = i;
        while (j + 1 < b->count && retired[j + 1])
            j++;
        size_t l = strlen(list);
        if (j > i)
            snprintf(list + l, sizeof list - l, "%s%u-%u", l ? ", " : "", i + 1, j + 1);
        else
            snprintf(list + l, sizeof list - l, "%s%u", l ? ", " : "", i + 1);
        i = j;
    }
    char *body;
    if (asprintf(&body, "%s\nOwner: %s\nFingerprint: %s\nDrop bundle: %s\nSHA3-256: %s\nKeys: %u, %u day%s each, %s "
                 "to %s\nRetired early: %s", NOTICE_HEAD, label, fps, idh, shah, b->count, b->days,
                 b->days == 1 ? "" : "s", d1, d2, list[0] ? list : "none") < 0)
        return NULL;
    return body;
}

/* the "Retired early:" line's keys into retired (count entries): 0, or -1 */
static int notice_retired(const char *msg, uint32_t count, uint8_t *retired)
{
    static const char tag[] = "\nRetired early: ";
    const char *p = strstr(msg, tag);
    memset(retired, 0, count);
    if (!p)
        return -1;
    p += sizeof tag - 1;
    if (!strncmp(p, "none", 4))
        return 0;
    while (*p && *p != '\n') {
        char *e;
        unsigned long a = strtoul(p, &e, 10), b = a;
        if (e == p)
            return -1;
        if (*e == '-') {
            const char *q = e + 1;
            b = strtoul(q, &e, 10);
            if (e == q)
                return -1;
        }
        if (a < 1 || b < a || b > count)
            return -1;
        for (unsigned long i = a; i <= b; i++)
            retired[i - 1] = 1;
        p = e;
        if (*p == ',')
            p++;
        while (*p == ' ')
            p++;
    }
    return 0;
}

static int sign_text(const char *id_path, const char *text, size_t len, char **armored, int verbose,
                     const char *const *fence_paths, int nfence, int ver);
static int write_out(const char *path, const void *buf, size_t n, int force);

/* --drop-notice PUB.pnp-drop [PRIV.pnp-drop.key] --identity YOU.pnp-id: writes PUB.pnp-drop.notice */
static int cmd_notice(const char *pub, const char *priv_opt, const struct ropts *o)
{
    char err[1024], *priv = NULL, *out = NULL, *body = NULL, *armored = NULL;
    struct rm_bundle b;
    struct rm_bkey k;
    struct rm_id me;
    uint8_t states[RM_MAX_KEYS], retired[RM_MAX_KEYS];
    int ret = 1;
    memset(&me, 0, sizeof me);
    if (!o->identity) {
        say("--drop-notice needs --identity YOUR.pnp-id (the drop bundle's owner signs it)");
        return 2;
    }
    if (rm_bundle_read(pub, &b, err, sizeof err) < 0) {
        say("%s", err);
        return 1;
    }
    if (!b.drop) {
        say("%s isn't a public drop bundle", pub);
        return 1;
    }
    if (priv_opt ? !(priv = strdup(priv_opt)) : asprintf(&priv, "%s.key", pub) < 0)
        goto out;
    if (rm_bkey_read(priv, &k, states, sizeof states, err, sizeof err) < 0 || memcmp(k.id, b.id, RM_ID_LEN)) {
        say("%s: %s", priv, err[0] ? err : "isn't this drop bundle's private half");
        say("a drop notice lists the keys you retired early, so it needs the private drop bundle: give it after the "
            "public one");
        goto out;
    }
    if (read_id(&me, o->identity, 1) < 0)
        goto out;
    if (memcmp(me.pk, b.owner_pk, PNP_SLH_PK) || (b.ver == 2 && (me.ver != 2 || memcmp(me.ed_pk, b.owner_ed, PNP_ED_PK)))) {
        say("%s isn't the identity that owns %s", o->identity, pub);
        goto out;
    }
    int32_t today = grp_today(0);
    uint32_t nret = 0;
    for (uint32_t i = 0; i < b.count; i++) { /* destroyed while a sender could still pick it: retired early */
        int32_t first, last;
        rm_drop_window(b.start, b.days, i, &first, &last);
        retired[i] = states[i] != 0 && last >= today;
        nret += retired[i];
    }
    body = notice_body(pub, &b, retired);
    if (!body) {
        say("can't read %s", pub);
        goto out;
    }
    if ((o->out ? !(out = strdup(o->out)) : asprintf(&out, "%s.notice", pub) < 0) || !out)
        goto out;
    const char *paths[] = {pub, priv, out, o->identity};
    if (sign_text(o->identity, body, strlen(body), &armored, o->verbose, paths, 4, b.ver) == 0 &&
        write_out(out, armored, strlen(armored), o->force) == 0) {
        note("wrote %s: a signed drop notice (%u key%s retired early). Publish it beside the drop bundle: pnp --to "
             "reads it and refuses an outdated bundle or a retired key. Make a new one whenever you retire keys or "
             "replace the bundle.", out, nret, nret == 1 ? "" : "s");
        ret = 0;
    }
out:
    explicit_bzero(&me, sizeof me);
    free(priv);
    free(out);
    free(body);
    free(armored);
    return ret;
}

/* --to with a drop bundle: its drop notice (given, or found beside it as BUNDLE.notice), checked against the bundle
 * and today's key idx. 0 to go on, -1 after saying why not. */
static int check_notice(const char *bundle, const struct rm_bundle *b, uint32_t idx, const char *given)
{
    char *path = NULL, *t = NULL, *msg = NULL, *want = NULL, err[1024], day[16];
    size_t n, mlen, siglen;
    uint8_t *sig = malloc(RS_LEN2), digest[64], retired[RM_MAX_KEYS];
    struct rs_info in;
    int ret = -1;
    if (!sig || (given ? !(path = strdup(given)) : asprintf(&path, "%s.notice", bundle) < 0))
        goto out;
    if (!given && access(path, F_OK) < 0) {
        note("no drop notice beside the bundle (%s): pnp can't check that this is %s's current drop bundle, or "
             "that today's key wasn't retired. Look for one where you found the bundle.", path, b->owner_label);
        ret = 0;
        goto out;
    }
    t = read_text(path, RS_END_MESSAGE, NOTICE_MAX, &n);
    if (!t)
        goto out;
    if (rs_dearmor_message(t, n, &msg, &mlen, sig, &siglen, err, sizeof err) < 0 ||
        rs_parse(sig, siglen, &in, err, sizeof err) < 0) {
        say("%s: %s", path, err);
        goto out;
    }
    rs_hash_buf(msg, mlen, digest);
    if (!rs_check(sig, siglen, digest) || memcmp(in.pk, b->owner_pk, PNP_SLH_PK) || in.ver != b->ver ||
        (b->ver == 2 && memcmp(in.ed_pk, b->owner_ed, PNP_ED_PK))) {
        say("%s isn't signed by this drop bundle's owner (or was changed after signing): not using the bundle",
            path);
        goto out;
    }
    if (strncmp(msg, NOTICE_HEAD, sizeof NOTICE_HEAD - 1) || notice_retired(msg, b->count, retired) < 0 ||
        !(want = notice_body(bundle, b, retired)) || strcmp(want, msg)) {
        say("%s, signed by %s, is about a different drop bundle (or a different version of it): this one isn't "
            "their current drop bundle. Look for the current one.", path, b->owner_label);
        goto out;
    }
    if (in.created >= 0 && in.created <= 2932896)
        grp_day_str(in.created, day);
    else
        snprintf(day, sizeof day, "?");
    if (retired[idx]) {
        say("%s (dated %s) says today's key, key %u, was retired: %s can't read packages sent with it. Look for "
            "their current drop bundle.", path, day, idx + 1, b->owner_label);
        goto out;
    }
    note("drop notice of %s, signed by %s: this is the drop bundle it names, and today's key isn't retired (a newer "
         "notice could say otherwise: check its date)", day, b->owner_label);
    ret = 0;
out:
    free(path);
    free(t);
    free(msg);
    free(want);
    free(sig);
    return ret;
}

static int cmd_to(const char *bundle, char *const *ins, int nin, const struct ropts *o)
{
    const char *in = ins[0];
    char err[1024];
    struct rm_bundle b;
    struct rm_id me, owner;
    struct pnp_rng rng;
    uint8_t myfp[RM_FP_LEN], ownfp[RM_FP_LEN];
    int ret = 1, rng_open = 0;
    char *out = NULL, *reply = NULL, *reply_key = NULL, *keep = NULL;
    int made_reply = 0;
    memset(&me, 0, sizeof me);
    pnp_remote_warning();
    if (rm_bundle_read(bundle, &b, err, sizeof err) < 0) {
        say("%s", err);
        return 1;
    }
    if (!b.drop && !o->identity) {
        say("--to needs --identity YOUR.pnp-id: every package is signed, so the recipient knows it's from you");
        return 2;
    }
    if (!b.drop && (o->forget || o->notice)) {
        say("--forget-identity and --notice go with a drop bundle; this is a bundle made for one correspondent");
        return 2;
    }
    if (!b.drop && o->reply && b.ver != 2) {
        say("--reply goes with a drop bundle or a v2 bundle; this is a v1 bundle made for one correspondent");
        return 2;
    }
    if (b.ver == 2)
        rm_fingerprint2(b.owner_pk, b.owner_ed, ownfp);
    else
        rm_fingerprint(b.owner_pk, ownfp);
    if (trusted(ownfp, &owner) < 0) {
        warn_same_name(b.owner_label, b.owner_pk, ownfp, "this bundle's owner");
        say("this bundle's owner (%s) isn't trusted yet: check their identity's fingerprint with them, then pnp "
            "--trust THEIR.pnp-id.pub", b.owner_label);
        return 1;
    }
    if (o->identity && read_id(&me, o->identity, 1) < 0)
        goto out;
    if (o->identity && b.ver == 2 && me.ver != 2) {
        say("%s is a v1 identity, and this is a v2 bundle: run pnp --upgrade-identity %s and send %s the upgrade "
            "statement it makes", o->identity, o->identity, b.owner_label);
        goto out;
    }
    if (b.ver == 2)
        rm_id_fp(&me, myfp);
    else
        rm_fingerprint(me.pk, myfp); /* a v1 bundle: the v1 fingerprint of the SLH-DSA key */
    if (b.ver == 1)
        note("this is a v1 bundle: the package will be v1 (PNP Remote v1, no X25519 or Ed25519, sender in the clear "
             "for a paired package)");
    int32_t today = grp_today(0);
    uint32_t idx = 0;
    if (b.drop) { /* the key for today: anyone may use it */
        int32_t first, last;
        char day[16];
        if (today < b.start) {
            grp_day_str(b.start, day);
            say("this drop bundle's first key is for %s onwards: it can't be used yet", day);
            goto out;
        }
        if (today > b.expires) {
            grp_day_str(b.expires, day);
            say("this drop bundle's last key ended on %s: look for %s's current drop bundle", day, b.owner_label);
            goto out;
        }
        idx = (uint32_t)(today - b.start) / b.days;
        rm_drop_window(b.start, b.days, idx, &first, &last);
        if (check_notice(bundle, &b, idx, o->notice) < 0)
            goto out;
    } else if (memcmp(myfp, b.for_fp, RM_FP_LEN)) {
        say("this bundle was made for someone else, not for %s: each correspondent needs their own bundle (two "
            "senders using one would pick the same keys)", me.label);
        goto out;
    } else if (b.expires && today > b.expires) {
        char day[16];
        grp_day_str(b.expires, day);
        say("this bundle expired on %s: ask %s for a new one", day, b.owner_label);
        goto out;
    }
    /* one file: FILE.pnp; several: FIRST+N.pnp (N: how many more), unless -o */
    if (o->out)
        out = strdup(o->out);
    else if (nin > 1 ? asprintf(&out, "%s+%d.pnp", in, nin - 1) < 0 : asprintf(&out, "%s.pnp", in) < 0)
        out = NULL;
    if (!out)
        goto out;
    if ((o->reply && (asprintf(&reply, "%s.reply.pnp-bundle", out) < 0 || asprintf(&reply_key, "%s.key", reply) < 0)) ||
        (b.drop && !o->identity && !o->forget && asprintf(&keep, "%s.sender.pnp-id", out) < 0))
        goto out;
    for (const char *f, *const *fp = (const char *const[]){reply, reply_key, keep, NULL}; (f = *fp); fp++) {
        struct stat st;
        if (!o->force && lstat(f, &st) == 0) { /* checked before anything is made */
            say("%s already exists (use -f to replace it)", f);
            goto out;
        }
    }
    const char *paths[16] = {bundle, out, o->identity};
    int np = 3;
    for (int i = 0; i < nin && np < 16; i++) { /* the files' folders (each different one, up to the fence's room) */
        char *d = pnp_dir_of(ins[i]);
        int seen = 0;
        for (int j = 3; j < np && d; j++) {
            char *e = pnp_dir_of(paths[j]);
            seen |= e && !strcmp(d, e);
            free(e);
        }
        free(d);
        if (!seen)
            paths[np++] = ins[i];
    }
    /* the files checked before a key is taken: each a regular file, names all different (several files) */
    for (int i = 0; i < nin; i++) {
        struct stat st;
        const char *slash = strrchr(ins[i], '/'), *name = slash ? slash + 1 : ins[i];
        if (stat(ins[i], &st) < 0 || !S_ISREG(st.st_mode)) {
            say("%s isn't a regular file pnp can read", ins[i]);
            goto out;
        }
        if (nin > 1 && !rm_name_ok(name, strlen(name))) {
            say("%s: its name can't go in a package (1-255 bytes, a file's own name)", ins[i]);
            goto out;
        }
        for (int j = 0; nin > 1 && j < i; j++) {
            const char *sj = strrchr(ins[j], '/');
            if (!strcmp(name, sj ? sj + 1 : ins[j])) {
                say("two files are named %s: a package needs every name different", name);
                goto out;
            }
        }
    }
    if (pnp_rng_start(&rng, o->verbose, "package") < 0)
        goto out;
    rng_open = 1;
    if (b.drop && !o->identity) { /* a new identity, for this package alone */
        if (rm_id_new(&me, "anonymous", b.ver, &rng, err, sizeof err) < 0) {
            say("%s", err);
            goto out;
        }
        rm_id_fp(&me, myfp);
    }
    if (np < 16) /* more different folders than the fence takes: run without it rather than fail */
        fence(paths, np);
    if (b.drop) {
        int32_t first, last;
        char d1[16], d2[16], fps[80];
        rm_drop_window(b.start, b.days, idx, &first, &last);
        grp_day_str(first, d1), grp_day_str(last, d2), rm_fp_str(myfp, fps);
        note("drop key %u of %u (for %s to %s; everyone sending to %s in those days uses it)", idx + 1, b.count, d1, d2,
             b.owner_label);
        note("signing as %s, fingerprint %s%s", me.label, fps, o->identity ? "" : " (a new identity, made for this "
                                                                                  "package)");
    } else if (take_key(&b, &idx) < 0) {
        goto out;
    }
    if (o->reply) { /* a bundle for the owner to answer with, owned by the identity that signs, of the same version */
        note("making a reply bundle of %ld key%s for %s...", o->reply, o->reply == 1 ? "" : "s", b.owner_label);
        made_reply = 1;
        if (rm_bundle_make(b.ver, reply, reply_key, &me, ownfp, (uint32_t)o->reply, today + 365, NULL, NULL, o->force,
                           &rng, keygen_progress, err, sizeof err) < 0) {
            say("%s", err);
            goto out;
        }
    }
    if (nin > 1)
        note("encrypting %d files for %s with key %u of %u (signing takes a few seconds)...", nin, b.owner_label,
             idx + 1, b.count);
    else
        note("encrypting %s for %s with key %u of %u (signing takes a few seconds)...", in, b.owner_label, idx + 1,
             b.count);
    int er = b.ver == 2 ? rm_env_encrypt((const char *const *)ins, nin, out, bundle, &b, idx, &me, reply, o->size,
                                         o->force, &rng, err, sizeof err)
                        : rm_pkg_encrypt((const char *const *)ins, nin, out, bundle, &b, idx, &me, b.drop ? reply : NULL,
                                         o->size, o->force, &rng, err, sizeof err);
    if (er < 0) {
        if (b.drop)
            say("%s", err);
        else
            say("%s (key %u is recorded as used all the same: a key is never risked twice)", err, idx + 1);
        goto out;
    }
    if (nin > 1)
        note("wrote %s: %d files (their names inside, encrypted), PNP Remote v%d, COMPUTATIONAL SECURITY", out, nin,
             b.ver);
    else
        note("wrote %s: PNP Remote v%d, COMPUTATIONAL SECURITY", out, b.ver);
    if (reply) { /* its public half went inside the package */
        unlink(reply);
        note("kept %s: it opens %s's answers (they get its public half inside the package)", reply_key,
             b.owner_label);
    }
    if (b.ver == 2 && !b.drop)
        note("the sender and the signature are sealed inside: an observer can't tell from the package who sent it");
    if (b.drop) {
        if (keep) {
            if (rm_id_write_priv(&me, keep, NULL, NULL, o->force, err, sizeof err) < 0)
                say("warning: the package was written, but your identity for it couldn't be kept: %s", err);
            else
                note("kept %s, the identity that signed it: with it you can show later that you sent this package "
                     "(pnp --remote-sign). Delete it to leave nothing that links you to it.", keep);
        } else if (!o->identity) {
            note("the identity that signed it wasn't kept (--forget-identity)");
        }
        note("nothing outside the encryption says who sent it");
    }
    ret = 0;
out:
    if (ret && made_reply && reply && reply_key) { /* a failed send leaves no reply bundle behind */
        unlink(reply);
        unlink(reply_key);
    }
    if (rng_open)
        pnp_rng_close(&rng);
    explicit_bzero(&me, sizeof me);
    free(out);
    free(reply);
    free(reply_key);
    free(keep);
    return ret;
}

/* a drop bundle's days: its keys, today's key, and (the owner's view, states given) how many are live */
static void drop_days(int32_t start, uint32_t days, uint32_t count, uint32_t grace, int priv, const uint8_t *states)
{
    char d1[16], d2[16];
    int32_t first, last, today = grp_today(0);
    rm_drop_window(start, days, count - 1, &first, &last);
    grp_day_str(start, d1), grp_day_str(last, d2);
    printf("keys: %u, %u day%s each, %s to %s\n", count, days, days == 1 ? "" : "s", d1, d2);
    printf("each key's private half is destroyed %u day%s after its days end\n", grace, grace == 1 ? "" : "s");
    if (today < start)
        printf("today: before the first key\n");
    else if (today > last)
        printf("today: after the last key (the bundle is over)\n");
    else {
        uint32_t i = (uint32_t)(today - start) / days;
        rm_drop_window(start, days, i, &first, &last);
        grp_day_str(first, d1), grp_day_str(last, d2);
        printf("today: key %u (%s to %s)\n", i + 1, d1, d2);
    }
    if (priv > 0 && states) {
        uint32_t n = 0;
        for (uint32_t i = 0; i < count; i++)
            n += states[i] != 0;
        printf("live: %u, destroyed or retired: %u\n", count - n, n);
    }
}

static int cmd_info(const char *path)
{
    char err[1024], day[16], h[2 * RM_ID_LEN + 1];
    struct rm_bundle b;
    struct rm_bkey k;
    uint8_t states[RM_MAX_KEYS];
    err[0] = 0;
    int isb = rm_bundle_read(path, &b, err, sizeof err) == 0;
    if (!isb && strstr(err, "signature")) { /* a bundle whose owner's signature fails isn't shown as one */
        say("%s", err);
        return 1;
    }
    uint8_t ofp[RM_FP_LEN];
    char ofps[80], owords[RS_WORDS_MAX];
    if (isb) { /* the owner's fingerprint, and a loud word if the name is a trusted identity's and the key isn't */
        struct rm_id t;
        if (b.ver == 2)
            rm_fingerprint2(b.owner_pk, b.owner_ed, ofp);
        else
            rm_fingerprint(b.owner_pk, ofp);
        rm_fp_str(ofp, ofps);
        rs_fp_words(ofp, owords);
        if (trusted(ofp, &t) < 0)
            warn_same_name(b.owner_label, b.owner_pk, ofp, "this bundle's owner");
    }
    if (isb && b.drop) {
        hex(b.id, RM_ID_LEN, h);
        printf("public drop bundle %s (Remote v%d)\nowner: %s\nowner's fingerprint (v%d): %s\nin words: %s\n", h,
               b.ver, b.owner_label, b.ver, ofps, owords);
        drop_days(b.start, b.days, b.count, b.grace, 0, NULL);
        return 0;
    }
    if (isb) {
        hex(b.id, RM_ID_LEN, h);
        printf("public key bundle %s (Remote v%d)\nowner: %s\nowner's fingerprint (v%d): %s\nin words: %s\n", h,
               b.ver, b.owner_label, b.ver, ofps, owords);
        struct rm_id f;
        char fps[80];
        rm_fp_str(b.for_fp, fps);
        if (trusted(b.for_fp, &f) == 0)
            printf("for: %s\n", f.label);
        else
            printf("for: the identity %s (yours, if this bundle was sent to you)\n", fps);
        grp_day_str(b.created, day);
        printf("made: %s\n", day);
        grp_day_str(b.expires, day);
        printf("expires: %s\n", b.expires ? day : "never");
        char *dir = state_dir("remote"), *sp = NULL;
        uint8_t used[RM_MAX_KEYS];
        memset(used, 0, sizeof used);
        if (dir && asprintf(&sp, "%s/%s", dir, h) >= 0) {
            int fd = open(sp, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                if (read(fd, used, b.count) < 0)
                    memset(used, 0, sizeof used);
                close(fd);
            }
        }
        free(dir);
        free(sp);
        uint32_t n = 0;
        for (uint32_t i = 0; i < b.count; i++)
            n += used[i] != 0;
        printf("keys: %u, used by you: %u, left: %u\n", b.count, n, b.count - n);
        return 0;
    }
    if (rm_bkey_read(path, &k, states, sizeof states, err, sizeof err) == 0 && k.drop) {
        hex(k.id, RM_ID_LEN, h);
        printf("private drop bundle %s (Remote v%d)%s\n", h, k.ver, k.prot ? " (locked with a passphrase)" : "");
        drop_days(k.start, k.days, k.count, k.grace, 1, states);
        return 0;
    }
    if (rm_bkey_read(path, &k, states, sizeof states, err, sizeof err) == 0) {
        hex(k.id, RM_ID_LEN, h);
        printf("private key bundle %s (Remote v%d)%s\n", h, k.ver, k.prot ? " (locked with a passphrase)" : "");
        struct rm_id f;
        printf("for: %s\n", trusted(k.for_fp, &f) == 0 ? f.label : "(an identity no longer trusted)");
        grp_day_str(k.expires, day);
        printf("expires: %s\n", k.expires ? day : "never");
        uint32_t n = 0;
        for (uint32_t i = 0; i < k.count; i++)
            n += states[i] != 0;
        printf("keys: %u, used and destroyed: %u, left: %u\n", k.count, n, k.count - n);
        return 0;
    }
    say("%s isn't a key bundle", path);
    return 1;
}

/* ---- signatures: a file (detached, .pnp-rsig) or a message in text; public identities as text ---- */

static const char SIGN_NOTE[] = "PNP Remote signature: COMPUTATIONAL SECURITY only (v2: it holds while SLH-DSA "
                                "(SHAKE256) or Ed25519 (SHA-512) does; v1: while SHAKE256 does), never part of the P = "
                                "NP claim";

/* writes n bytes to path (failure-atomic, mode 0644), or to standard output for "-": 0, or -1 after saying why */
static int write_out(const char *path, const void *buf, size_t n, int force)
{
    char err[1024];
    if (!strcmp(path, "-")) {
        if (fwrite(buf, 1, n, stdout) != n || fflush(stdout)) {
            say("can't write to standard output");
            return -1;
        }
        return 0;
    }
    struct pnp_out o;
    if (pnp_out_open(&o, path, 0644, err, sizeof err) < 0) {
        say("%s", err);
        return -1;
    }
    int r = -1;
    if (pnp_write_all(o.fd, buf, n) < 0)
        say("can't write %s: %s", path, strerror(errno));
    else if (pnp_out_commit(&o, force, err, sizeof err) < 0)
        say("%s", err);
    else
        r = 0;
    pnp_out_discard(&o);
    return r;
}

/* signs text as the private identity at id_path: the signed message as text in *armored (malloc'd). ver: the
 * signature's format (0: the identity's own). Exit status. */
static int sign_text(const char *id_path, const char *text, size_t len, char **armored, int verbose,
                     const char *const *fence_paths, int nfence, int ver)
{
    char err[1024], *canon = NULL;
    size_t clen, siglen;
    struct rm_id me;
    struct pnp_rng rng;
    uint8_t digest[64], *sig = malloc(RS_LEN2);
    int ret = 1;
    *armored = NULL;
    memset(&me, 0, sizeof me);
    if (!sig)
        return 1;
    if (rs_canon(text, len, &canon, &clen, err, sizeof err) < 0) {
        say("%s", err);
        free(sig);
        return 1;
    }
    if (read_id(&me, id_path, 1) < 0)
        goto out0;
    if (!ver)
        ver = me.ver;
    if (ver == 2 && me.ver != 2) {
        say("%s is a v1 identity: it makes v1 signatures (pnp --upgrade-identity makes it v2)", id_path);
        goto out0;
    }
    if (pnp_rng_start(&rng, verbose, "signature") < 0)
        goto out0;
    if (fence_paths)
        fence(fence_paths, nfence);
    note("signing the message as %s (a few seconds)...", me.label);
    rs_hash_buf(canon, clen, digest);
    if (rs_sign(sig, &siglen, ver, RS_KIND_TEXT, digest, clen, &me, &rng, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    *armored = rs_armor_message(canon, clen, sig, siglen);
    ret = *armored ? 0 : 1;
out:
    pnp_rng_close(&rng);
out0:
    explicit_bzero(&me, sizeof me);
    free(canon);
    free(sig);
    return ret;
}

int pnp_remote_sign_text(const char *id_path, const char *text, size_t len, char **armored, int ver)
{
    say("%s", SIGN_NOTE);
    return sign_text(id_path, text, len, armored, 0, NULL, 0, ver == 1 ? 1 : 0);
}

static int cmd_sign(const char *in, const struct ropts *o)
{
    char err[1024];
    if (!o->identity) {
        say("--remote-sign needs --identity YOUR.pnp-id (the private identity that signs)");
        return 2;
    }
    say("%s", SIGN_NOTE);
    if (o->text) {
        char *out = NULL, *armored = NULL;
        size_t n;
        if (o->out)
            out = strdup(o->out);
        else if (!strcmp(in, "-"))
            out = strdup("-");
        else if (asprintf(&out, "%s.pnp-rsig.txt", in) < 0)
            out = NULL;
        char *text = out ? read_text(in, NULL, RS_TEXT_MAX + 1, &n) : NULL;
        int ret = 1;
        const char *paths[] = {strcmp(in, "-") ? in : NULL, strcmp(out ? out : "-", "-") ? out : NULL, o->identity};
        if (text && sign_text(o->identity, text, n, &armored, o->verbose, paths, 3, o->format) == 0 &&
            write_out(out, armored, strlen(armored), o->force) == 0) {
            if (strcmp(out, "-"))
                note("wrote %s: the message and its signature, as text to paste anywhere (%zu bytes)", out,
                     strlen(armored));
            ret = 0;
        }
        free(text);
        free(armored);
        free(out);
        return ret;
    }
    if (!strcmp(in, "-")) {
        say("a file signature needs a file; for a typed message use --text");
        return 2;
    }
    struct rm_id me;
    struct pnp_rng rng;
    uint8_t digest[64], *sig = malloc(RS_LEN2);
    uint64_t len;
    size_t siglen;
    char *out = NULL;
    int ret = 1, fd = -1, rng_open = 0;
    memset(&me, 0, sizeof me);
    if (!sig)
        return 1;
    if (o->out)
        out = strdup(o->out);
    else if (asprintf(&out, "%s.pnp-rsig", in) < 0)
        out = NULL;
    if (!out || read_id(&me, o->identity, 1) < 0)
        goto out;
    int ver = o->format ? o->format : me.ver;
    if (ver == 2 && me.ver != 2) {
        say("%s is a v1 identity: it makes v1 signatures (pnp --upgrade-identity makes it v2)", o->identity);
        goto out;
    }
    fd = open(in, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        say("can't open %s: %s", in, strerror(errno));
        goto out;
    }
    if (pnp_rng_start(&rng, o->verbose, "signature") < 0)
        goto out;
    rng_open = 1;
    const char *paths[] = {in, out, o->identity};
    fence(paths, 3);
    if (rs_hash_fd(fd, digest, &len) < 0) {
        say("can't read %s: %s", in, strerror(errno));
        goto out;
    }
    note("signing %s as %s (a few seconds)...", in, me.label);
    if (rs_sign(sig, &siglen, ver, RS_KIND_FILE, digest, len, &me, &rng, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    if (write_out(out, sig, siglen, o->force) < 0)
        goto out;
    note("wrote %s: a detached signature of %s (give both; check with pnp --remote-verify %s)", out, in, out);
    ret = 0;
out:
    if (rng_open)
        pnp_rng_close(&rng);
    if (fd >= 0)
        close(fd);
    explicit_bzero(&me, sizeof me);
    free(sig);
    free(out);
    return ret;
}

/* after a signature checks out mathematically: is its key trusted? Says which; 0 if trusted */
static int report_signer(const struct rs_info *in, const char *what)
{
    uint8_t fp[RM_FP_LEN];
    char fps[80], day[16], words[RS_WORDS_MAX];
    struct rm_id t;
    if (in->ver == 2)
        rm_fingerprint2(in->pk, in->ed_pk, fp);
    else
        rm_fingerprint(in->pk, fp);
    rm_fp_str(fp, fps);
    rs_fp_words(fp, words);
    if (in->created >= 0 && in->created <= 2932896)
        grp_day_str(in->created, day);
    else
        snprintf(day, sizeof day, "?");
    if (trusted(fp, &t) < 0) {
        warn_same_name(in->label, in->pk, fp, "the signer");
        say("the signature on %s is valid for the identity named \"%s\" with fingerprint %s (in words: %s), but "
            "that identity isn't one you trust: anyone can make an identity with any name. Check the fingerprint "
            "with its owner over another channel, then pnp --trust THEIR.pnp-id.pub, and check again",
            what, in->label, fps, words);
        return -1;
    }
    char label[RM_LABEL_MAX + 1];
    snprintf(label, sizeof label, "%s", t.label);
    note("good signature on %s from %s (a trusted identity, fingerprint %s), made %s: PNP Remote v%d, "
         "COMPUTATIONAL SECURITY", what, label, fps, day, in->ver);
    if (strcmp(in->label, t.label))
        note("note: the signature names itself \"%s\"; you trusted this identity as \"%s\"", in->label, label);
    return 0;
}

/* the verified message to standard output: as it is, or on a terminal with control characters shown as "?" (a
 * message can't move the cursor or change the terminal) */
static void print_message(const char *m, size_t n)
{
    int tty = isatty(STDOUT_FILENO);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)m[i];
        if (tty && ((c < 0x20 && c != '\n' && c != '\t') || c == 0x7f ||
                    (c == 0xc2 && i + 1 < n && (unsigned char)m[i + 1] >= 0x80 && (unsigned char)m[i + 1] < 0xa0)))
            putchar('?');
        else
            putchar(c);
    }
    putchar('\n');
    fflush(stdout);
}

static int verify_text(const char *text, size_t n)
{
    char err[1024], *msg = NULL;
    size_t mlen, siglen;
    uint8_t digest[64], *sig = malloc(RS_LEN2);
    struct rs_info in;
    int ret = 1;
    if (!sig)
        return 1;
    if (rs_dearmor_message(text, n, &msg, &mlen, sig, &siglen, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    rs_parse(sig, siglen, &in, err, sizeof err);
    note("checking the signature (PNP Remote: COMPUTATIONAL SECURITY)...");
    rs_hash_buf(msg, mlen, digest);
    if (!rs_check(sig, siglen, digest)) {
        say("the signature doesn't match the message: it was changed after signing (or the signature is damaged)");
        goto out;
    }
    if (report_signer(&in, "the message") < 0)
        goto out;
    if (!quiet) {
        fprintf(stderr, "pnp: the signed message:\n");
        fflush(stderr);
    }
    print_message(msg, mlen);
    ret = 0;
out:
    free(msg);
    free(sig);
    return ret;
}

int pnp_remote_verify_text(const char *text, size_t len) { return verify_text(text, len); }

static int cmd_verify(const char *sigpath, const char *file)
{
    char err[1024];
    uint8_t m[RM_MAGIC_LEN] = {0};
    int fd = -1;
    if (strcmp(sigpath, "-")) {
        fd = open(sigpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            say("can't open %s: %s", sigpath, strerror(errno));
            return 1;
        }
        if (read(fd, m, sizeof m) < 0)
            memset(m, 0, sizeof m);
    }
    if (memcmp(m, RS_MAGIC, RM_MAGIC_LEN) && memcmp(m, RS_MAGIC2, RM_MAGIC_LEN)) { /* a signed message in text */
        if (fd >= 0)
            close(fd);
        if (file) {
            say("%s is a signed message (text): it holds its message, so give no file", sigpath);
            return 2;
        }
        size_t n;
        char *t = read_text(sigpath, RS_END_MESSAGE, 4 * RS_TEXT_MAX, &n);
        if (!t)
            return 1;
        const char *paths[] = {sigpath};
        fence(paths, strcmp(sigpath, "-") ? 1 : 0);
        int r = verify_text(t, n);
        free(t);
        return r;
    }
    /* a detached signature, and its file (by default the signature's name without .pnp-rsig) */
    uint8_t *sig = malloc(RS_LEN2 + 1), digest[64];
    char *fname = NULL;
    struct rs_info in;
    uint64_t len;
    int ret = 1, ffd = -1;
    ssize_t n = sig ? pread(fd, sig, RS_LEN2 + 1, 0) : -1;
    close(fd);
    if (n < 0 || rs_parse(sig, (size_t)n, &in, err, sizeof err) < 0) {
        say("%s: %s", sigpath, n < 0 ? "can't read it" : err);
        goto out;
    }
    if (in.kind != RS_KIND_FILE) {
        say("%s is a message's signature, not a file's", sigpath);
        goto out;
    }
    if (file)
        fname = strdup(file);
    else {
        size_t l = strlen(sigpath);
        if (l > 9 && !strcmp(sigpath + l - 9, ".pnp-rsig"))
            fname = strndup(sigpath, l - 9);
        else {
            say("%s doesn't end in .pnp-rsig: name the signed file after it", sigpath);
            goto out;
        }
    }
    if (!fname)
        goto out;
    ffd = open(fname, O_RDONLY | O_CLOEXEC);
    if (ffd < 0) {
        say("can't open %s: %s", fname, strerror(errno));
        goto out;
    }
    const char *paths[] = {sigpath, fname};
    fence(paths, 2);
    note("checking %s's signature (PNP Remote: COMPUTATIONAL SECURITY)...", fname);
    if (rs_hash_fd(ffd, digest, &len) < 0) {
        say("can't read %s: %s", fname, strerror(errno));
        goto out;
    }
    if (len != in.len) {
        say("%s isn't the file that was signed (%llu bytes, the signed file had %llu)", fname,
            (unsigned long long)len, (unsigned long long)in.len);
        goto out;
    }
    if (!rs_check(sig, (size_t)n, digest)) {
        say("the signature doesn't match %s: the file was changed after signing (or the signature is damaged)",
            fname);
        goto out;
    }
    if (report_signer(&in, fname) < 0)
        goto out;
    ret = 0;
out:
    if (ffd >= 0)
        close(ffd);
    free(sig);
    free(fname);
    return ret;
}

/* a public identity as text: *armored malloc'd. From a public or a private identity file. Exit status. */
int pnp_remote_export_text(const char *id_path, char **armored)
{
    struct rm_id id;
    *armored = NULL;
    if (read_id(&id, id_path, 0) < 0)
        return 1;
    *armored = rs_armor_id(&id);
    explicit_bzero(&id, sizeof id);
    return *armored ? 0 : 1;
}

static int cmd_export(const char *id_path, const struct ropts *o)
{
    char *t;
    if (pnp_remote_export_text(id_path, &t))
        return 1;
    int r = write_out(o->out ? o->out : "-", t, strlen(t), o->force);
    if (!r)
        note("%s%sshare this text with your correspondents; they paste it into pnp --trust - and compare its "
             "fingerprint with you over another channel before typing yes", o->out ? o->out : "",
             o->out ? ": " : "");
    free(t);
    return r ? 1 : 0;
}

int pnp_remote_trust_text(const char *text, size_t len, const char *expect)
{
    char err[1024];
    struct rm_id id;
    if (rs_dearmor_id(text, len, &id, err, sizeof err) < 0) {
        say("%s", err);
        return 1;
    }
    const char *ex[1] = {expect};
    return trust_id(&id, ex, expect && *expect ? 1 : 0);
}

/* ---- --upgrade-identity: a v1 identity becomes v2, keeping its SLH-DSA key and adding an Ed25519 one ---- */

static int cmd_upgrade(const char *path, const struct ropts *o)
{
    char err[1024], *pub = NULL, *aside = NULL, *aside_pub = NULL, *stmt = NULL;
    struct rm_id v1, v2;
    struct pnp_rng rng;
    struct pnp_protect pp;
    struct protect_opts po = o->po;
    uint8_t key[32], magic[RM_MAGIC_LEN] = {0}, *st = malloc(RM_UPGRADE_LEN);
    int ret = 1, rng_open = 0, moved = 0, moved_pub = 0, has_pub;
    struct stat sb;
    memset(&v1, 0, sizeof v1);
    memset(&v2, 0, sizeof v2);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        if (read(fd, magic, sizeof magic) < 0)
            memset(magic, 0, sizeof magic);
        close(fd);
    }
    if (!st || read_id(&v1, path, 1) < 0)
        goto out;
    if (v1.ver != 1) {
        say("%s is already a v2 identity", path);
        goto out;
    }
    if (asprintf(&pub, "%s.pub", path) < 0 || asprintf(&aside, "%s.v1", path) < 0 ||
        asprintf(&aside_pub, "%s.v1", pub) < 0 || asprintf(&stmt, "%s-upgrade", path) < 0 || !pub || !aside ||
        !aside_pub || !stmt)
        goto out;
    has_pub = lstat(pub, &sb) == 0;
    for (const char *f, *const *fp = (const char *const[]){aside, has_pub ? aside_pub : NULL, stmt, NULL}; (f = *fp);
         fp++)
        if (!o->force && lstat(f, &sb) == 0) {
            say("%s already exists (use -f to replace it)", f);
            goto out;
        }
    if (pnp_rng_start(&rng, o->verbose, "identity key") < 0)
        goto out;
    rng_open = 1;
    v2 = v1; /* the same name and SLH-DSA key pair, a new Ed25519 key of its own */
    v2.ver = 2;
    v2.created = grp_today(0);
    if (pnp_rng_fill(&rng, v2.ed_sk, PNP_ED_SEED, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    pnp_ed25519_pub(v2.ed_pk, v2.ed_sk);
    note("signing the upgrade statement with both keys (a few seconds)...");
    if (rm_upgrade_make(st, &v1, &v2, &rng, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    /* locked as the v1 identity was (with a new salt: the same passphrase may be given again) */
    if (!memcmp(magic, RM_MAGIC_ID_PRIV_P, RM_MAGIC_LEN))
        po.on = 1;
    if (po.on && pnp_protect_make(&pp, key, &po, "the v2 private identity") < 0)
        goto out;
    const char *paths[] = {path};
    fence(paths, 1);
    if (rename(path, aside) < 0) {
        say("can't move %s aside to %s: %s", path, aside, strerror(errno));
        goto out;
    }
    moved = 1;
    if (has_pub) {
        if (rename(pub, aside_pub) < 0) {
            say("can't move %s aside to %s: %s", pub, aside_pub, strerror(errno));
            goto out;
        }
        moved_pub = 1;
    }
    if (rm_id_write_priv(&v2, path, po.on ? &pp : NULL, key, 0, err, sizeof err) < 0 ||
        rm_id_write_pub(&v2, pub, 0, err, sizeof err) < 0 || write_out(stmt, st, RM_UPGRADE_LEN, o->force) < 0) {
        if (err[0])
            say("%s", err);
        unlink(path), unlink(pub), unlink(stmt);
        goto out;
    }
    moved = moved_pub = 0;
    uint8_t fp1[RM_FP_LEN], fp2[RM_FP_LEN];
    char f1[80], f2[80], words[RS_WORDS_MAX];
    rm_id_fp(&v1, fp1);
    rm_id_fp(&v2, fp2);
    rm_fp_str(fp1, f1), rm_fp_str(fp2, f2), rs_fp_words(fp2, words);
    printf("%s\n%s\n", f2, words);
    fflush(stdout);
    note("%s is now a v2 identity (v2 fingerprint above; v1 fingerprint %s). The v1 files are kept as %s%s%s.", path,
         f1, aside, has_pub ? " and " : "", has_pub ? aside_pub : "");
    note("send %s to everyone who trusts your v1 identity: pnp --trust %s accepts it without a new fingerprint "
         "check, because your v1 key signed it. New correspondents check the v2 fingerprint as usual.", stmt, stmt);
    ret = 0;
out:
    if (moved_pub)
        rename(aside_pub, pub);
    if (moved)
        rename(aside, path);
    if (rng_open)
        pnp_rng_close(&rng);
    explicit_bzero(&v1, sizeof v1);
    explicit_bzero(&v2, sizeof v2);
    explicit_bzero(key, sizeof key);
    free(st);
    free(pub);
    free(aside);
    free(aside_pub);
    free(stmt);
    return ret;
}

/* ---- decrypting (called by pnp_decrypt for a PNPRC001 file) ---- */

/* the private bundle for bundle ID id: given, or found beside the package or in the current folder */
static char *find_bkey(const char *pkg, const uint8_t id[RM_ID_LEN], char *const *keys, int nkeys)
{
    char err[512];
    struct rm_bkey k;
    for (int i = 0; i < nkeys; i++)
        if (rm_bkey_read(keys[i], &k, NULL, 0, err, sizeof err) == 0 && !memcmp(k.id, id, RM_ID_LEN))
            return strdup(keys[i]);
    if (nkeys)
        return NULL;
    char *dirs[2] = {pnp_dir_of(pkg), strdup(".")};
    char *found = NULL;
    for (int d = 0; d < 2 && !found; d++) {
        DIR *dp = dirs[d] ? opendir(dirs[d]) : NULL;
        struct dirent *e;
        while (dp && !found && (e = readdir(dp))) {
            size_t l = strlen(e->d_name);
            if ((l < 15 || strcmp(e->d_name + l - 15, ".pnp-bundle.key") != 0) &&
                (l < 13 || strcmp(e->d_name + l - 13, ".pnp-drop.key") != 0))
                continue;
            char *p = join(dirs[d], e->d_name);
            if (p && rm_bkey_read(p, &k, NULL, 0, err, sizeof err) == 0 && !memcmp(k.id, id, RM_ID_LEN))
                found = p;
            else
                free(p);
        }
        if (dp)
            closedir(dp);
    }
    free(dirs[0]);
    free(dirs[1]);
    return found;
}

int pnp_remote_decrypt(const char *pkg, char *const *keys, int nkeys, const char *out_opt, int force,
                       const char *passfile, int verify)
{
    char err[1024];
    struct rm_pkg p;
    struct rm_bkey k;
    struct rm_id sender;
    uint8_t key[32] = {0}; /* filled by pnp_protect_open when the bundle is locked */
    int ret = 1;
    char *bkey = NULL, *out = NULL, *sender_path = NULL, *reply_path = NULL;
    quiet = pnp_is_quiet(); /* -q, from pnp_decrypt's command line */
    pnp_remote_warning();
    if (rm_pkg_peek(pkg, &p, err, sizeof err) < 0) {
        say("%s", err);
        return 1;
    }
    bkey = find_bkey(pkg, p.bundle_id, keys, nkeys);
    if (!bkey) {
        if (p.drop)
            say("no private drop bundle for %s: give it with -k NAME.pnp-drop.key (the drop bundle it was sent with)",
                pkg);
        else
            say("no private bundle for %s: give it with -k NAME.pnp-bundle.key (it's the bundle you made for the "
                "sender, or the drop bundle it was sent with)", pkg);
        return 1;
    }
    if (rm_bkey_read(bkey, &k, NULL, 0, err, sizeof err) < 0) {
        say("%s", err);
        goto out;
    }
    if (k.ver != p.ver) {
        say("%s is a v%d private bundle, and %s a v%d package: not the bundle it was sent with", bkey, k.ver, pkg,
            p.ver);
        goto out;
    }
    int drop = p.ver == 2 ? k.drop : p.drop; /* a v2 package doesn't say: its private bundle does */
    if (drop)
        memset(&sender, 0, sizeof sender); /* a drop package's sender is inside it */
    else if (trusted(k.for_fp, &sender) < 0) {
        say("the bundle was made for an identity that is no longer in your trusted identities: trust it again "
            "(pnp --trust) to check this package's signature");
        goto out;
    }
    if (!verify) {
        if (out_opt)
            out = strdup(out_opt);
        else {
            size_t l = strlen(pkg);
            if (l > 4 && !strcmp(pkg + l - 4, ".pnp"))
                out = strndup(pkg, l - 4);
            else {
                say("%s doesn't end in .pnp: name the output with -o", pkg);
                goto out;
            }
        }
        if (!out)
            goto out;
    }
    struct rm_drop_info di;
    memset(&di, 0, sizeof di);
    /* side files: a drop sender's public identity, and a reply bundle if there is one (v2: paired packages too) */
    if (out && (drop || p.ver == 2)) {
        if ((drop && asprintf(&sender_path, "%s.from.pnp-id.pub", out) < 0) ||
            asprintf(&reply_path, "%s.reply.pnp-bundle", out) < 0)
            goto out;
        struct stat st;
        for (int i = 0; i < 2 && !force; i++) {
            const char *f = i ? reply_path : sender_path;
            if (f && lstat(f, &st) == 0) {
                say("%s already exists (use -f to replace it)", f);
                goto out;
            }
        }
        di.sender_path = sender_path, di.reply_path = reply_path;
    }
    if (k.prot) {
        g_passfile = passfile;
        if (pnp_protect_open(&k.pp, key, passfile, "the private bundle") < 0)
            goto out;
    }
    const char *paths[] = {pkg, bkey, out};
    fence(paths, 3);
    if (p.ver == 2)
        note("opening the sealed header%s, checking the tag and the signature, then decrypting (PNP Remote v2: "
             "COMPUTATIONAL SECURITY)...", drop ? "" : " (it must name the identity the bundle was made for)");
    else if (drop)
        note("decrypting with drop key %u, then checking the signature inside (PNP Remote: COMPUTATIONAL "
             "SECURITY)...", (unsigned)p.idx + 1);
    else
        note("checking %s's signature, then decrypting (PNP Remote: COMPUTATIONAL SECURITY)...", sender.label);
    char *files = NULL;
    int dr;
    if (p.ver == 2) {
        struct rm_env_info ei;
        memset(&ei, 0, sizeof ei);
        ei.sender_path = sender_path, ei.reply_path = reply_path;
        dr = rm_env_decrypt(pkg, bkey, k.prot ? key : NULL, out, force, verify, &files, &ei, err, sizeof err);
        di.sender = ei.sender, di.has_reply = ei.has_reply, di.first = ei.first, di.last = ei.last;
    } else {
        dr = rm_pkg_decrypt(pkg, bkey, drop ? NULL : sender.pk, k.prot ? key : NULL, out, force, verify, &files,
                            drop ? &di : NULL, err, sizeof err);
    }
    if (dr < 0) {
        say("%s", err);
        goto out;
    }
    if (err[0])
        say("warning: %s", err);
    char who[RM_LABEL_MAX + 32] = "";
    if (drop) { /* who signed it: nothing more is known than this identity, unless it's one you trust */
        uint8_t fp[RM_FP_LEN];
        char fps[80], words[RS_WORDS_MAX], label[RM_LABEL_MAX + 1];
        struct rm_id t;
        rm_id_fp(&di.sender, fp);
        rm_fp_str(fp, fps);
        rs_fp_words(fp, words);
        if (trusted(fp, &t) == 0) {
            snprintf(label, sizeof label, "%s", t.label);
            snprintf(who, sizeof who, "%s (a trusted identity)", label);
            note("signed by %s, a trusted identity, fingerprint %s", label, fps);
        } else {
            snprintf(who, sizeof who, "an unknown sender");
            warn_same_name(di.sender.label, di.sender.pk, fp, "the sender");
            note("signed by an identity you don't trust, named \"%s\" (anyone can pick any name), fingerprint %s "
                 "(in words: %s)", di.sender.label, fps, words);
        }
    }
    int nf = 0;
    for (const char *f = files; f && *f; f++)
        nf += *f == '\n';
    if (verify && drop)
        note("%s checks out: intact, signed by the identity inside%s (nothing written)", pkg,
             di.has_reply ? ", with a reply bundle" : "");
    else if (verify)
        note("%s checks out: signed by %s, intact (nothing written; the key was kept)", pkg, sender.label);
    else if (drop && files)
        note("wrote the folder %s with %d files: from %s (signature checked), PNP Remote v%d, COMPUTATIONAL "
             "SECURITY", out, nf, who, p.ver);
    else if (drop)
        note("wrote %s: from %s (signature checked), PNP Remote v%d, COMPUTATIONAL SECURITY", out, who, p.ver);
    else if (files)
        note("wrote the folder %s with %d files: from %s (signature checked), PNP Remote v%d, COMPUTATIONAL "
             "SECURITY; key %u destroyed", out, nf, sender.label, p.ver, (unsigned)p.idx + 1);
    else
        note("wrote %s: from %s (signature checked), PNP Remote v%d, COMPUTATIONAL SECURITY; key %u destroyed", out,
             sender.label, p.ver, (unsigned)p.idx + 1);
    for (char *f = files, *nl; f && (nl = strchr(f, '\n')); f = nl + 1) {
        *nl = 0;
        note("  %s", f);
    }
    free(files);
    if (!verify && di.has_reply)
        note("a reply bundle came with it: %s (%spnp --to %s --identity YOUR.pnp-id FILE)", reply_path,
             drop ? "trust the sender's identity, then " : "", reply_path);
    if (drop && !verify) {
        char d1[16], d2[16];
        grp_day_str(di.first, d1), grp_day_str(di.last, d2);
        note("the sender's public identity: %s (trust it with pnp --trust to answer, or to check what it signs "
             "later)", sender_path);
        note("drop key %u (for %s to %s) stays until its time is over: others may send with it", (unsigned)p.idx + 1,
             d1, d2);
    }
    ret = 0;
out:
    explicit_bzero(key, sizeof key);
    free(bkey);
    free(out);
    free(sender_path);
    free(reply_path);
    return ret;
}

int pnp_is_remote_package(const char *path)
{
    uint8_t m[RM_MAGIC_LEN];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    int r = read(fd, m, sizeof m) == (ssize_t)sizeof m &&
            (!memcmp(m, RM_MAGIC_PKG, RM_MAGIC_LEN) || !memcmp(m, RM_MAGIC_PKG2, RM_MAGIC_LEN) ||
             !memcmp(m, RM_MAGIC_ENV, RM_MAGIC_LEN) ||
             !memcmp(m, RM_MAGIC_DPKG, RM_MAGIC_LEN) || !memcmp(m, RM_MAGIC_DPKG2, RM_MAGIC_LEN));
    close(fd);
    return r;
}

/* ---- the command line ---- */

int pnp_remote_cli(int argc, char **argv)
{
    enum { O_IDENTITY = 400, O_FP, O_TRUST, O_KEYGEN, O_TO, O_INFO, O_ID, O_FOR, O_EXPIRES, O_INDEF, O_PROTECT, O_KDF,
           O_PASSFILE, O_SIZE, O_SIGN, O_VERIFY, O_EXPORT, O_TEXT, O_DROP, O_RETIRE, O_DAYS, O_START, O_GRACE, O_KEYS,
           O_REPLY, O_FORGET, O_FORMAT, O_EXPECT, O_CARD, O_NOTICE, O_UPGRADE, O_DNOTICE };
    static const struct option lo[] = {
        {"remote-identity", required_argument, NULL, O_IDENTITY}, {"fingerprint", no_argument, NULL, O_FP},
        {"trust", no_argument, NULL, O_TRUST},       {"remote-keygen", required_argument, NULL, O_KEYGEN},
        {"to", required_argument, NULL, O_TO},       {"bundle-info", no_argument, NULL, O_INFO},
        {"identity", required_argument, NULL, O_ID}, {"for", required_argument, NULL, O_FOR},
        {"expires", required_argument, NULL, O_EXPIRES}, {"indefinite", no_argument, NULL, O_INDEF},
        {"protect", no_argument, NULL, O_PROTECT},   {"kdf-memory", required_argument, NULL, O_KDF},
        {"passphrase-file", required_argument, NULL, O_PASSFILE}, {"size", required_argument, NULL, O_SIZE},
        {"remote-sign", required_argument, NULL, O_SIGN}, {"remote-verify", required_argument, NULL, O_VERIFY},
        {"export-identity", required_argument, NULL, O_EXPORT}, {"text", no_argument, NULL, O_TEXT},
        {"remote-drop", required_argument, NULL, O_DROP}, {"retire-drop", required_argument, NULL, O_RETIRE},
        {"days", required_argument, NULL, O_DAYS},   {"start", required_argument, NULL, O_START},
        {"grace", required_argument, NULL, O_GRACE}, {"keys", required_argument, NULL, O_KEYS},
        {"reply", required_argument, NULL, O_REPLY}, {"forget-identity", no_argument, NULL, O_FORGET},
        {"remote-format", required_argument, NULL, O_FORMAT}, {"expect", required_argument, NULL, O_EXPECT},
        {"card", no_argument, NULL, O_CARD},         {"notice", required_argument, NULL, O_NOTICE},
        {"upgrade-identity", required_argument, NULL, O_UPGRADE},
        {"drop-notice", required_argument, NULL, O_DNOTICE},
        {"output", required_argument, NULL, 'o'},    {"force", no_argument, NULL, 'f'},
        {"quiet", no_argument, NULL, 'q'},           {"verbose", no_argument, NULL, 'v'},
        {NULL, 0, NULL, 0},
    };
    struct ropts o;
    memset(&o, 0, sizeof o);
    o.po.mib = PNP_PROTECT_MIB;
    int cmd = 0, c;
    const char *cmdarg = NULL;
    long count = 0;
    optind = 0;
    while ((c = getopt_long(argc, argv, "o:fqv", lo, NULL)) != -1) {
        char *end;
        switch (c) {
        case O_IDENTITY: case O_FP: case O_TRUST: case O_KEYGEN: case O_TO: case O_INFO: case O_SIGN: case O_VERIFY:
        case O_EXPORT: case O_DROP: case O_RETIRE: case O_UPGRADE: case O_DNOTICE:
            if (cmd) {
                say("one command at a time");
                return 2;
            }
            cmd = c, cmdarg = optarg;
            break;
        case O_ID: o.identity = optarg; break;
        case O_FOR: o.forwho = optarg; break;
        case O_EXPIRES:
            errno = 0;
            o.expires_days = strtol(optarg, &end, 10);
            if (errno || *end || o.expires_days < 1 || o.expires_days > 36500) {
                say("--expires takes a number of days from 1 to 36500");
                return 2;
            }
            o.expires_set = 1;
            break;
        case O_INDEF: o.indefinite = 1; break;
        case O_DAYS: case O_GRACE: case O_REPLY: {
            long lo2 = c == O_DAYS ? 1 : c == O_GRACE ? 0 : 1, hi = c == O_DAYS ? RM_DROP_DAYS_MAX : c == O_GRACE
                                                                                                   ? RM_GRACE_MAX
                                                                                                   : RM_MAX_KEYS;
            errno = 0;
            long v = strtol(optarg, &end, 10);
            if (errno || *end || end == optarg || v < lo2 || v > hi) {
                say("--%s takes a number from %ld to %ld", c == O_DAYS ? "days" : c == O_GRACE ? "grace" : "reply", lo2,
                    hi);
                return 2;
            }
            if (c == O_DAYS)
                o.days = v, o.days_set = 1;
            else if (c == O_GRACE)
                o.grace = v, o.grace_set = 1;
            else
                o.reply = v;
            break;
        }
        case O_START:
            if (grp_parse_day(optarg, &o.start) < 0) {
                say("--start takes a date, YYYY-MM-DD");
                return 2;
            }
            o.start_set = 1;
            break;
        case O_KEYS: {
            errno = 0;
            o.keys_from = strtol(optarg, &end, 10);
            o.keys_to = o.keys_from;
            if (!errno && *end == '-')
                o.keys_to = strtol(end + 1, &end, 10);
            if (errno || *end || o.keys_from < 1 || o.keys_to < o.keys_from || o.keys_to > RM_MAX_KEYS) {
                say("--keys takes a key number, or a range like 3-7");
                return 2;
            }
            break;
        }
        case O_FORGET: o.forget = 1; break;
        case O_FORMAT:
            if (strcmp(optarg, "1") && strcmp(optarg, "2")) {
                say("--remote-format takes 1 or 2");
                return 2;
            }
            o.format = optarg[0] - '0';
            break;
        case O_EXPECT:
            if (o.nexpect == (int)(sizeof o.expect / sizeof *o.expect)) {
                say("at most %d --expect", (int)(sizeof o.expect / sizeof *o.expect));
                return 2;
            }
            o.expect[o.nexpect++] = optarg;
            break;
        case O_CARD: o.card = 1; break;
        case O_NOTICE: o.notice = optarg; break;
        case O_TEXT: o.text = 1; break;
        case O_PROTECT: o.po.on = 1; break;
        case O_KDF:
            errno = 0;
            o.po.mib = (uint32_t)strtoul(optarg, &end, 10);
            if (errno || *end || o.po.mib < PNP_PROTECT_MIB_MIN || o.po.mib > PNP_PROTECT_MIB_MAX) {
                say("--kdf-memory takes MiB from %u to %u", PNP_PROTECT_MIB_MIN, PNP_PROTECT_MIB_MAX);
                return 2;
            }
            break;
        case O_PASSFILE: o.po.passfile = o.passfile = optarg; break;
        case O_SIZE: {
            unsigned long long n = strtoull(optarg, &end, 10);
            int shift = !*end ? 0 : !end[1] ? (*end == 'K' ? 10 : *end == 'M' ? 20 : *end == 'G' ? 30 : -1) : -1;
            if (shift < 0 || n == 0 || n > (RM_PKG_MAX_N >> shift)) {
                say("--size takes bytes (or K, M, G), from 1M to 256G");
                return 2;
            }
            o.size = (uint64_t)n << shift;
            if (o.size < RM_PKG_MIN_N) {
                say("--size: a remote package is at least 1M");
                return 2;
            }
            break;
        }
        case 'o': o.out = optarg; break;
        case 'f': o.force = 1; break;
        case 'q': quiet = 1; break;
        case 'v': o.verbose = 1; break;
        default: return 2;
        }
    }
    pnp_set_quiet(quiet);
    g_passfile = o.passfile;
    if (o.indefinite && o.expires_set) {
        say("--expires and --indefinite don't go together");
        return 2;
    }
    if ((o.expires_set || o.indefinite || o.forwho) && cmd != O_KEYGEN) {
        say("--for, --expires and --indefinite go with --remote-keygen");
        return 2;
    }
    if (o.size && cmd != O_TO) {
        say("--size goes with --to");
        return 2;
    }
    if (o.text && cmd != O_SIGN) {
        say("--text goes with --remote-sign");
        return 2;
    }
    if ((o.days_set || o.start_set || o.grace_set) && cmd != O_DROP) {
        say("--days, --start and --grace go with --remote-drop");
        return 2;
    }
    if (o.keys_from && cmd != O_RETIRE) {
        say("--keys goes with --retire-drop");
        return 2;
    }
    if ((o.reply || o.forget) && cmd != O_TO) {
        say("--reply and --forget-identity go with --to (and a drop bundle)");
        return 2;
    }
    if (o.format && cmd != O_IDENTITY && cmd != O_KEYGEN && cmd != O_DROP && cmd != O_SIGN) {
        say("--remote-format goes with --remote-identity, --remote-keygen, --remote-drop and --remote-sign (a "
            "package's format follows its bundle's)");
        return 2;
    }
    if (o.nexpect && cmd != O_TRUST) {
        say("--expect goes with --trust");
        return 2;
    }
    if (o.card && cmd != O_FP) {
        say("--card goes with --fingerprint");
        return 2;
    }
    if (o.notice && cmd != O_TO) {
        say("--notice goes with --to (and a drop bundle)");
        return 2;
    }
    if (o.forget && o.identity) {
        say("--forget-identity is for the new identity --to makes when you give no --identity");
        return 2;
    }
    pnp_remote_sweep(quiet);
    int nargs = argc - optind;
    switch (cmd) {
    case O_IDENTITY:
        if (nargs) {
            say("--remote-identity NAME takes no file");
            return 2;
        }
        return cmd_identity(cmdarg, &o);
    case O_FP:
    case O_TRUST:
    case O_INFO:
        if (nargs != 1) {
            say("give one file");
            return 2;
        }
        return cmd == O_FP ? cmd_fingerprint(argv[optind], &o) : cmd == O_TRUST ? cmd_trust(argv[optind], &o)
                                                                                 : cmd_info(argv[optind]);
    case O_KEYGEN:
        errno = 0;
        count = strtol(cmdarg, NULL, 10);
        if (count < 1 || count > RM_MAX_KEYS || nargs) {
            say("--remote-keygen N: N keys, from 1 to %d", RM_MAX_KEYS);
            return 2;
        }
        return cmd_keygen(count, &o);
    case O_TO:
        if (nargs < 1 || nargs > RM_FILES_MAX) {
            say("--to BUNDLE --identity YOUR.pnp-id FILE...: 1 to %d files", RM_FILES_MAX);
            return 2;
        }
        return cmd_to(cmdarg, argv + optind, nargs, &o);
    case O_SIGN:
        if (nargs) {
            say("--remote-sign FILE --identity YOUR.pnp-id [--text]: one file at a time");
            return 2;
        }
        return cmd_sign(cmdarg, &o);
    case O_VERIFY:
        if (nargs > 1) {
            say("--remote-verify SIGNATURE [FILE]");
            return 2;
        }
        return cmd_verify(cmdarg, nargs ? argv[optind] : NULL);
    case O_EXPORT:
        if (nargs) {
            say("--export-identity ID takes no other file (-o to write it to one)");
            return 2;
        }
        return cmd_export(cmdarg, &o);
    case O_DROP:
        errno = 0;
        count = strtol(cmdarg, NULL, 10);
        if (count < 1 || count > RM_MAX_KEYS || nargs) {
            say("--remote-drop N: N keys, from 1 to %d", RM_MAX_KEYS);
            return 2;
        }
        return cmd_drop(count, &o);
    case O_UPGRADE:
        if (nargs) {
            say("--upgrade-identity YOUR.pnp-id takes no other file");
            return 2;
        }
        return cmd_upgrade(cmdarg, &o);
    case O_DNOTICE:
        if (nargs > 1) {
            say("--drop-notice DROP.pnp-drop [DROP.pnp-drop.key] --identity YOUR.pnp-id");
            return 2;
        }
        return cmd_notice(cmdarg, nargs ? argv[optind] : NULL, &o);
    case O_RETIRE:
        if (nargs) {
            say("--retire-drop FILE.pnp-drop.key [--keys N|N-M]");
            return 2;
        }
        return cmd_retire(cmdarg, &o);
    }
    return 2;
}
