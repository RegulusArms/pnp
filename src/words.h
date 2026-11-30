/* The EFF large word list (data/eff_large_wordlist.txt, CC BY 3.0 US, made into build/wordlist.h by the Makefile):
 * 7776 = 6^5 words. --gen-passphrase draws from it (main.c), and PNP Remote writes fingerprints in it. */
#ifndef PNP_WORDS_H
#define PNP_WORDS_H

#include <stddef.h>
#include <stdint.h>

#define PNP_NWORDS 7776
extern const char *const pnp_words[PNP_NWORDS];

/* A 32-byte fingerprint as 20 words (docs/remote-format.md): its bytes as a big-endian number in base 7776, most
 * significant digit first, 20 digits with leading zeros kept, digit d being word d of the list (abacus = 0). All
 * 256 bits, no shortening (7776^20 > 2^256, so the first word is always one of the first 1,379). out: at least
 * RS_WORDS_MAX bytes, words separated by single spaces. */
#define RS_WORDS_MAX 220
void rs_fp_words(const uint8_t fp[32], char *out);
/* Reads a fingerprint given as 64 hex digits (spaces allowed) or as 20 words (any whitespace, any case, each in
 * the list, the value below 2^256): 0, or -1 with err. */
int rs_fp_parse(const char *text, uint8_t fp[32], char *err, size_t errlen);

#endif
