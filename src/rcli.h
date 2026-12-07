/* PNP Remote's command line (rcli.c): --remote-identity, --fingerprint, --trust, --remote-keygen, --to,
 * --bundle-info, --remote-sign, --remote-verify, --export-identity, --remote-drop, --retire-drop, each with
 * --cylinder; and decrypting a remote or drop package, which pnp_decrypt hands over when it sees one. */
#ifndef PNP_RCLI_H
#define PNP_RCLI_H

#include <stddef.h>

/* 1 if the command line holds a PNP Remote command */
int pnp_is_remote_command(int argc, char **argv);
/* 1 if that command makes a package (--to), so the layer processes must be started first (main.c), else 0. Looks
 * at argv only. */
int pnp_remote_needs_layers(int argc, char **argv);
/* runs it; the exit status */
int pnp_remote_cli(int argc, char **argv);
/* 1 if path starts with a remote package's magic */
int pnp_is_remote_package(const char *path);
/* decrypts (or with verify, checks) a remote package; keys: -k files (the private bundle). Exit status. */
int pnp_remote_decrypt(const char *pkg, char *const *keys, int nkeys, const char *out_opt, int force,
                       const char *passfile, int verify);
/* for the interactive mode, the same as --remote-sign --text, --remote-verify on pasted text, --export-identity and
 * --trust on pasted text; each prints what the command would and returns its exit status. armored: malloc'd. */
int pnp_remote_sign_text(const char *id_path, const char *text, size_t len, char **armored);
int pnp_remote_verify_text(const char *text, size_t len);
int pnp_remote_export_text(const char *id_path, char **armored);
int pnp_remote_trust_text(const char *text, size_t len, const char *expect);
/* destroys the keys of the drop bundles made here whose time is over (every run calls it; q: say nothing unless
 * something fails) */
void pnp_remote_sweep(int q);
/* the code cylinder whose pnp-remote folder holds PNP Remote's state (trusted identities, spent keys, the drop list)
 * and gets new private identities and bundles; NULL or "": the machine's state folder. check: say loudly when a drive
 * with this name was used before with another filesystem UUID, and remember it on first use (drives.c), as the
 * command line does; the interactive mode shows that on its own screen. 0, or -1 after saying why (not a folder). */
int pnp_remote_set_cylinder(const char *path, int check);
/* the interactive mode calls this first: no Landlock fence (it goes on browsing afterwards) */
void pnp_remote_interactive(void);
/* the warning shown before every remote encrypt and decrypt, line by line (NULL-terminated), and printing it */
extern const char *const RM_WARNING_LINES[];
void pnp_remote_warning(void);

#endif
