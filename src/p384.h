/* P-384 (NIST SP 800-186 3.2.1.4): ECDH (SP 800-56A: the shared secret is the x-coordinate) and ECDSA (FIPS 186-5,
 * SHA-384, nonces by RFC 6979 hedged with fresh bytes as its section 3.6 allows, low s). The classical part of every
 * Remote v3 signature and the classical KEM of the outer layer: one curve under both, as Curve25519 was in v2.
 *
 * Keys are SEC 1 compressed points, 0x02 or 0x03 (y's parity) || x, 49 bytes. A point is read only if the first byte
 * is 2 or 3, x < p, and x has a y on the curve; the point at infinity has no such encoding. Scalars are 48 bytes,
 * big-endian, in [1, n-1]. Point arithmetic uses the complete formulas of Renes, Costello and Batina (EUROCRYPT
 * 2016, Algorithms 4 and 6), so no input point is a special case and nothing branches on secret data.
 * docs/research.md: FIPS 186-5, SP 800-186, SP 800-56A, SEC 1, RFC 6979, Renes-Costello-Batina. */
#ifndef PNP_P384_H
#define PNP_P384_H

#include <stddef.h>
#include <stdint.h>

#define PNP_P384_PK 49  /* compressed public key */
#define PNP_P384_SK 48  /* private scalar */
#define PNP_P384_SIG 96 /* r || s, big-endian */
#define PNP_P384_SS 48  /* ECDH shared secret: the x-coordinate */
#define PNP_P384_HEDGE 48 /* fresh bytes mixed into each signature's nonce */

/* 1 if sk is in [1, n-1] (constant time), else 0 */
int pnp_p384_sk_ok(const uint8_t sk[PNP_P384_SK]);
/* pk = sk x G, compressed; -1 if sk is not in [1, n-1] */
int pnp_p384_pub(uint8_t pk[PNP_P384_PK], const uint8_t sk[PNP_P384_SK]);
/* 1 if pk is a point pnp reads (the checks above), else 0 */
int pnp_p384_pk_ok(const uint8_t pk[PNP_P384_PK]);
/* ss = x(sk x Q); -1 if Q isn't a valid point, sk isn't in range, or the result is the point at infinity */
int pnp_p384_ecdh(uint8_t ss[PNP_P384_SS], const uint8_t sk[PNP_P384_SK], const uint8_t pk[PNP_P384_PK]);
/* ECDSA over SHA-384(m). hedge: PNP_P384_HEDGE fresh bytes for RFC 6979's additional data, or NULL for plain RFC
 * 6979 (the tests). s is always written low (s <= n/2). -1 if sk isn't in range. */
int pnp_p384_sign(uint8_t sig[PNP_P384_SIG], const uint8_t sk[PNP_P384_SK], const void *m, size_t mlen,
                  const uint8_t *hedge);
/* 0 if sig is a valid low-s signature of m under pk, else -1 (high s, r or s of 0 or >= n, a bad key: all refused) */
int pnp_p384_verify(const uint8_t sig[PNP_P384_SIG], const uint8_t pk[PNP_P384_PK], const void *m, size_t mlen);

#endif
