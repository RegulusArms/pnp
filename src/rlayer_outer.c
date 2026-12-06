/* The outer layer's own steps (rlayer.h): sntrup1277 and ECDH P-384 beside Classic McEliece, the combiner, the
 * keystream and the tags. docs/remote-format.md "Packages" gives the bytes.
 *
 * Nothing here uses Keccak (src/keccak.c), and neither do sntrup1277 (SHA-512 only), P-384, BLAKE2b or pnp's random
 * sources. FrodoKEM, ML-KEM, Classic McEliece and the inner combiner all run on Keccak, so if pnp's Keccak were wrong
 * a package would still rest on this path: sntrup1277 against a quantum attacker, with ECDH P-384 against a
 * classical one. The file is kept apart from rlayer.c (whose inner combiner is SHAKE256) so that tests/run.sh (part
 * build) can list its undefined symbols with nm and find no Keccak among them; test builds also trap any Keccak
 * call the outer worker makes outside McEliece's own (keccak.c, pnp_keccak_trap). */
#define _GNU_SOURCE
#include "rlayer.h"

#include "p384.h"
#include "rng.h"
#include "sntrup.h"

#include <stdio.h>
#include <string.h>

void rl_combine_outer(uint8_t k[RL_OKEYS], const uint8_t ss_mce[32], const uint8_t ss_nt[32],
                      const uint8_t ss_p[PNP_P384_SS], const uint8_t hdr[RM_PKG_HDR], const uint8_t bind[RL_BIND_LEN])
{
    /* prk = BLAKE2b-512("PNP Remote v3 outer" || McEliece's secret || sntrup1277's || P-384's (48: the x-coordinate)
     * || the clear header (every ciphertext, the ephemeral P-384 key among them) || SHA3-256 of McEliece's public key
     * || the recipient's sntrup1277 key || its P-384 key); then each key = keyed BLAKE2b-256(prk, its name). Each
     * secret has a fixed length, so the input has one parse. The McEliece key's SHA3-256 was computed by the main
     * process and only labels the key here: it binds it, it hides nothing. The other two keys go in raw, as X-Wing
     * takes X25519's (docs/remote-format.md says why): sntrup1277's whole (2 KB), since hashing it would put Keccak
     * (SHA3-256) on the one path that has none, and a DH secret alone isn't bound to the exchange. */
    static const char dom[] = "PNP Remote v3 outer";
    static const char *const name[3] = {"stream", "tag", "sealed tag"};
    uint8_t prk[64];
    struct pnp_blake2b s;
    pnp_blake2b_init(&s, 64);
    pnp_blake2b_update(&s, dom, sizeof dom - 1);
    pnp_blake2b_update(&s, ss_mce, 32);
    pnp_blake2b_update(&s, ss_nt, 32);
    pnp_blake2b_update(&s, ss_p, PNP_P384_SS);
    pnp_blake2b_update(&s, hdr, RM_PKG_HDR);
    pnp_blake2b_update(&s, bind, 32);
    pnp_blake2b_update(&s, bind + RM_PKH, PNP_SNTRUP1277_PK + PNP_P384_PK);
    pnp_blake2b_final(&s, prk);
    for (int i = 0; i < 3; i++) {
        pnp_blake2b_init_key(&s, 32, prk, sizeof prk);
        pnp_blake2b_update(&s, name[i], strlen(name[i]));
        pnp_blake2b_final(&s, k + 32 * i);
    }
    explicit_bzero(prk, sizeof prk);
    explicit_bzero(&s, sizeof s);
}

static void block_input(uint8_t m[9], uint8_t nonce, uint64_t ctr)
{
    m[0] = nonce;
    for (int i = 0; i < 8; i++)
        m[1 + i] = (uint8_t)(ctr >> (8 * i));
}

void rl_outer_block(uint8_t out[64], const uint8_t key[32], uint8_t nonce, uint64_t ctr)
{
    uint8_t m[9];
    block_input(m, nonce, ctr);
    struct pnp_blake2b s;
    pnp_blake2b_init_key(&s, 64, key, 32);
    pnp_blake2b_update(&s, m, sizeof m);
    pnp_blake2b_final(&s, out);
    explicit_bzero(&s, sizeof s);
}

void rl_os_init(struct rl_ostream *o, const uint8_t key[32], uint8_t nonce)
{
    pnp_blake2b_init_key(&o->keyed, 64, key, 32);
    pnp_blake2b_key_block(&o->keyed);
    o->ctr = 0, o->nonce = nonce, o->used = 64;
}

void rl_os_xor(struct rl_ostream *o, uint8_t *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (o->used == 64) {
            uint8_t m[9];
            block_input(m, o->nonce, o->ctr);
            struct pnp_blake2b s = o->keyed;
            pnp_blake2b_update(&s, m, sizeof m);
            pnp_blake2b_final(&s, o->blk);
            explicit_bzero(&s, sizeof s);
            o->ctr++, o->used = 0;
        }
        buf[i] ^= o->blk[o->used++];
    }
}

void rl_otag_init(struct pnp_blake2b *t, const uint8_t key[32]) { pnp_blake2b_init_key(t, RL_TAG, key, 32); }

void rl_otag(uint8_t t[RL_TAG], const uint8_t key[32], const uint8_t *m, size_t n)
{
    struct pnp_blake2b b;
    rl_otag_init(&b, key);
    pnp_blake2b_update(&b, m, n);
    pnp_blake2b_final(&b, t);
    explicit_bzero(&b, sizeof b);
}

/* sntrup1277's random bytes, straight from pnp's sources (rng.c hashes nothing on the way) */
struct ntrnd {
    struct pnp_rng *rng;
    int failed;
    char *err;
    size_t errlen;
};
static void nt_rnd(void *ctx, uint8_t *out, size_t n)
{
    struct ntrnd *c = ctx;
    if (c->failed || pnp_rng_fill(c->rng, out, n, c->err, c->errlen) < 0) {
        c->failed = 1;
        memset(out, 0, n);
    }
}

int rl_outer_encaps(struct pnp_rng *rng, uint8_t *out, uint8_t ss_nt[32], uint8_t ss_p[PNP_P384_SS],
                    uint8_t esk[PNP_P384_SK], const uint8_t *nt_pk, const uint8_t *p_pk, char *err, size_t errlen)
{
    /* both keys checked before any random byte is drawn: what is refused depends only on public bytes */
    if (!pnp_sntrup_pk_ok(&PNP_SNTRUP1277, nt_pk)) {
        snprintf(err, errlen, "the bundle's sntrup1277 key is damaged");
        return RL_BADKEY;
    }
    if (!pnp_p384_pk_ok(p_pk)) {
        snprintf(err, errlen, "the bundle's P-384 key isn't a point on the curve");
        return RL_BADPOINT;
    }
    struct ntrnd c = {rng, 0, err, errlen};
    pnp_sntrup_enc(&PNP_SNTRUP1277, out, ss_nt, nt_pk, nt_rnd, &c);
    if (c.failed)
        return RL_SOURCE;
    /* the ephemeral scalar: 48 fresh bytes, drawn again while 0 or >= n (no reduction, so no bias; a redraw happens
     * with chance about 2^-189) */
    do {
        if (pnp_rng_fill(rng, esk, PNP_P384_SK, err, errlen) < 0)
            return RL_SOURCE;
    } while (!pnp_p384_sk_ok(esk));
    if (pnp_p384_pub(out + PNP_SNTRUP1277_CT, esk) < 0 || pnp_p384_ecdh(ss_p, esk, p_pk) < 0) {
        snprintf(err, errlen, "the bundle's P-384 key isn't a point on the curve");
        return RL_BADPOINT;
    }
    return 0;
}

int rl_outer_decaps(uint8_t ss_nt[32], uint8_t ss_p[PNP_P384_SS], uint8_t *nt_pk, uint8_t *p_pk, const uint8_t *nt_sk,
                    const uint8_t *p_sk, const uint8_t *nt_ct, const uint8_t *epk)
{
    if (pnp_p384_pub(p_pk, p_sk) < 0)
        return RL_BADKEY;
    if (pnp_p384_ecdh(ss_p, p_sk, epk) < 0)
        return RL_BADPOINT;
    pnp_sntrup_dec(&PNP_SNTRUP1277, ss_nt, nt_ct, nt_sk);
    memcpy(nt_pk, nt_sk + 2 * PNP_SNTRUP_SMALL(&PNP_SNTRUP1277), PNP_SNTRUP1277_PK); /* f, 1/g, then pk */
    return 0;
}
