/* SHA-3 and SHAKE (NIST FIPS 202): the Keccak-f[1600] permutation in a sponge. Shared by every PNP Remote
 * primitive (SLH-DSA, FrodoKEM, ML-KEM, Classic McEliece all use SHAKE or SHA3). docs/research.md: FIPS 202. */
#ifndef PNP_KECCAK_H
#define PNP_KECCAK_H

#include <stddef.h>
#include <stdint.h>

#define PNP_SHAKE128_RATE 168
#define PNP_SHAKE256_RATE 136
#define PNP_SHA3_256_RATE 136
#define PNP_SHA3_512_RATE 72

struct pnp_keccak {
    uint64_t a[25];
    size_t rate; /* bytes per block */
    size_t pos;  /* bytes absorbed into, or squeezed from, the current block */
    uint8_t pad; /* domain byte: 0x06 for SHA3, 0x1f for SHAKE */
    int squeezing;
};

void pnp_keccak_f1600(uint64_t a[25]);

#ifdef PNP_TEST
/* test builds only: while set, every Keccak call ends the process (_exit(12)). The outer layer's worker sets it, and
 * lifts it only around Classic McEliece's calls, to show nothing else there uses Keccak (rlayer.c TRAP). */
extern volatile int pnp_keccak_trap;
#endif

/* Incremental use: init, absorb any number of times, then squeeze any number of times (absorbing after
 * squeezing isn't allowed). pnp_keccak_wipe clears the state. */
void pnp_keccak_init(struct pnp_keccak *s, size_t rate, uint8_t pad);
void pnp_keccak_absorb(struct pnp_keccak *s, const void *in, size_t n);
void pnp_keccak_squeeze(struct pnp_keccak *s, void *out, size_t n);
void pnp_keccak_wipe(struct pnp_keccak *s);

static inline void pnp_shake128_init(struct pnp_keccak *s) { pnp_keccak_init(s, PNP_SHAKE128_RATE, 0x1f); }
static inline void pnp_shake256_init(struct pnp_keccak *s) { pnp_keccak_init(s, PNP_SHAKE256_RATE, 0x1f); }

/* One-shot forms. */
void pnp_shake128(void *out, size_t outlen, const void *in, size_t n);
void pnp_shake256(void *out, size_t outlen, const void *in, size_t n);
void pnp_sha3_256(uint8_t out[32], const void *in, size_t n);
void pnp_sha3_512(uint8_t out[64], const void *in, size_t n);

#endif
