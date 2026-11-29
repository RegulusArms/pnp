/* ML-KEM-1024 (NIST FIPS 203, formerly Kyber): a key encapsulation mechanism based on Module-LWE, one of PNP
 * Remote's three KEMs (the structured-lattice one, beside FrodoKEM's plain LWE). Computationally secure only.
 * docs/research.md: FIPS 203. */
#ifndef PNP_MLKEM_H
#define PNP_MLKEM_H

#include <stdint.h>

#define PNP_MLKEM_PK 1568 /* encapsulation key: ByteEncode12(t) || rho */
#define PNP_MLKEM_SK 3168 /* decapsulation key: ByteEncode12(s) || ek || H(ek) || z */
#define PNP_MLKEM_CT 1568
#define PNP_MLKEM_SS 32
#define PNP_MLKEM_KEYGEN_RND 64 /* d || z */
#define PNP_MLKEM_ENCAPS_RND 32 /* m */

/* rnd: fresh random bytes from pnp_rng (the test vectors pass fixed ones). FIPS 203 ML-KEM.KeyGen_internal. */
void pnp_mlkem_keygen(uint8_t pk[PNP_MLKEM_PK], uint8_t sk[PNP_MLKEM_SK], const uint8_t rnd[PNP_MLKEM_KEYGEN_RND]);

/* FIPS 203 ML-KEM.Encaps_internal, after the encapsulation key check (section 7.2): returns -1 for a key whose
 * coefficients aren't all below q (nothing written), else 0. */
int pnp_mlkem_encaps(uint8_t ct[PNP_MLKEM_CT], uint8_t ss[PNP_MLKEM_SS], const uint8_t pk[PNP_MLKEM_PK],
                     const uint8_t rnd[PNP_MLKEM_ENCAPS_RND]);

/* FIPS 203 ML-KEM.Decaps_internal, after the decapsulation key check (section 7.3: H(ek) matches the copy in the
 * key): returns -1 for a damaged key, else 0. A ciphertext not made for this key gives a pseudorandom secret
 * (implicit rejection), not an error. */
int pnp_mlkem_decaps(uint8_t ss[PNP_MLKEM_SS], const uint8_t ct[PNP_MLKEM_CT], const uint8_t sk[PNP_MLKEM_SK]);

/* 0 if the NTT tables match their definitions and the reduction is right (tests only). */
int pnp_mlkem_check_tables(void);

#endif
