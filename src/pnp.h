/* What main.c offers the interactive mode (tui.c), and the interactive mode's entry point. */
#ifndef PNP_PNP_H
#define PNP_PNP_H

#include <stddef.h>
#include <stdint.h>

#define MAX_SHARES 16 /* also the most key files decrypting takes */

/* --protect and its settings */
struct protect_opts {
    int on;
    uint32_t mib;         /* Argon2id memory */
    const char *passfile; /* NULL: ask on the terminal (or use the preset passphrase) */
};

#define MAX_HIDE 8 /* hidden files in one container (--hide) */

/* --hide: more files in the same container, each at its own random range with its own key, written to key_out
 * (a file name; with --shares, KEY_OUT.1, .2...). docs/hidden.md. */
struct hide_opts {
    int n;
    const char *path[MAX_HIDE];
    const char *key_out[MAX_HIDE];
};

/* the format written (--format, --size, --key-form, --hide) */
struct format_opts {
    int version;   /* 3 (a container: the default) or 2 (ciphertext as long as the file, + its tag) */
    uint64_t size; /* 003: the container's size in bytes; 0 = automatic (a power of two, at least 1 MiB) */
    int padded;    /* 003: keys padded to the length of a key for the whole container (--key-form padded) */
    const struct hide_opts *hide; /* 003: hidden files, or NULL */
};

/* --decoy: where the decoy key's range goes, and the keys already shown that it mustn't overlap */
struct decoy_opts {
    int at_set;
    uint64_t at;         /* --at: the range's offset in the container */
    char *const *check;  /* --check-against: whole, unprotected keys of the same container */
    int ncheck;
};

/* Encrypts in_path to out_opt (default in_path.pnp), with the key (or each share) at key_outs (folders or file
 * names; none: beside the ciphertext). The same as the command line. Returns 0, or 1 after saying why. */
int pnp_encrypt(const char *in_path, const char *out_opt, char *const *key_outs, int n_key_outs, int shares,
                int force, int verbose, const struct protect_opts *po, const struct format_opts *fo);
/* Decrypts ct_path with the key files given (none: found beside it). With verify, does every check decrypting
 * does (headers, IDs, sizes, the integrity check) but writes nothing (--verify). Returns 0, or 1 or 2 after saying
 * why. */
int pnp_decrypt(const char *ct_path, char *const *key_opts, int n_key_opts, const char *out_opt, int force,
                const char *passfile, int verify);
/* --decoy: a key, made from the container ct_path alone, that opens a range of it to the file innocent (docs/hidden.md).
 * The key (or its shares) goes to key_outs, as when encrypting; padded: --key-form padded. Returns 0, or 1 or 2
 * after saying why. */
int pnp_decoy(const char *ct_path, const char *innocent, const struct decoy_opts *d, char *const *key_outs,
              int n_key_outs, int shares, int force, int verbose, const struct protect_opts *po, int padded);
/* A passphrase used instead of asking, until cleared (for a batch of files). */
void pnp_preset_passphrase(const char *p, size_t len);
void pnp_clear_passphrase(void);
/* n words from the EFF list into buf, chosen with the hardware sources. 0, or -1 after saying why. */
int pnp_make_passphrase(int n, char *buf, size_t len, int verbose);

/* a scratch passphrase buffer of PNP_PASS_MAX bytes (which: 0 or 1) in main.c's locked, wiped region: for the
 * interactive mode's passphrases, so no copy sits in unlocked memory */
char *pnp_secure_buf(int which);

/* replaces control characters in s with "?", so a file name printed can't drive the terminal */
void pnp_clean(char *s);

/* For PNP Remote (rcli.c), main.c's own machinery: -q; the random sources (refusing without a hardware one, saying
 * which make the bytes, what: "pad", "key bundle"...); a new passphrase lock (asked twice, memory checked, KDF with
 * progress); unlocking with a passphrase. Each 0, or -1 after saying why. */
struct pnp_rng;
struct pnp_protect;
void pnp_set_quiet(int q);
int pnp_is_quiet(void);
int pnp_rng_start(struct pnp_rng *rng, int verbose, const char *what);
/* PNP Remote's layer processes (rlayer.c) are started before anything secret exists: pnp_layers_boot opens the
 * random sources first when the run may encrypt (quietly: a run that can't encrypt still decrypts), then forks
 * them. pnp_layer_rng: those sources (NULL when not opened, or no hardware source passed its start-up test);
 * pnp_rng_report says about them what pnp_rng_start would have (and refuses as it would). */
void pnp_layers_boot(int encrypt);
void pnp_layers_end(void); /* both ended, the sources closed; safe to call twice */
struct pnp_rng *pnp_layer_rng(void);
int pnp_rng_report(struct pnp_rng *rng, int verbose, const char *what);
int pnp_protect_make(struct pnp_protect *pp, uint8_t key[32], const struct protect_opts *po, const char *what);
int pnp_protect_open(const struct pnp_protect *pp, uint8_t key[32], const char *passfile, const char *what);
/* the interactive mode: "pnp" alone in a terminal */
int pnp_tui(void);

#endif
