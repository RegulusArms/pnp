/* Unit tests of PNP Remote's primitives: SHA-3/SHAKE, SLH-DSA, FrodoKEM, ML-KEM and Classic McEliece; and Remote
 * v2's SHA-512, X25519, Ed25519, fingerprints (and their words) and composite signatures. Expected values come from implementations independent of pnp's
 * C code (tests/pq_vectors.py writes tests/pq_vectors.h: hashlib, OpenSSL 3.5; tests/oqs_vectors.c writes
 * tests/oqs_vectors.h: liboqs; tests/c25519_vectors.py writes tests/c25519_vectors.h: hashlib, cryptography;
 * tests/remote_vectors.py writes tests/remote_vectors.h: hashlib, for the two layers' combiners and outer keystream) and
 * from FIPS 202's, RFC 7748's and RFC 8032's published examples. Prints PASS/FAIL lines; exits with the number of
 * failures. */
#define _GNU_SOURCE
#include "keccak.h"
#include "c25519.h"
#include "frodo.h"
#include "mceliece.h"
#include "mlkem.h"
#include "remote.h"
#include "rlayer.h"
#include "blake2b.h"
#include "sha512.h"
#include "slhdsa.h"
#include "words.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "c25519_vectors.h"
#include "oqs_vectors.h"
#include "pq_vectors.h"
#include "remote_vectors.h"

static int fails;

static void check(int ok, const char *what)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    fails += !ok;
}

static int same_hex(const uint8_t *b, size_t n, const char *hex)
{
    if (strlen(hex) != 2 * n)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1 || v != b[i])
            return 0;
    }
    return 1;
}

static size_t from_hex(uint8_t *b, size_t max, const char *hex)
{
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n && i < max; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1)
            return 0;
        b[i] = (uint8_t)v;
    }
    return n <= max ? n : 0;
}

static void msg(uint8_t *m, size_t n)
{
    for (size_t i = 0; i < n; i++)
        m[i] = (uint8_t)(i * 7 + 3);
}

static void hash(const char *alg, uint8_t *out, size_t outlen, const uint8_t *in, size_t n)
{
    if (!strcmp(alg, "sha3-256"))
        pnp_sha3_256(out, in, n);
    else if (!strcmp(alg, "sha3-512"))
        pnp_sha3_512(out, in, n);
    else if (!strcmp(alg, "shake128"))
        pnp_shake128(out, outlen, in, n);
    else
        pnp_shake256(out, outlen, in, n);
}

static void test_keccak(void)
{
    static uint8_t m[1000], out[400], out2[400];
    msg(m, sizeof m);
    int ok = 1;
    for (size_t i = 0; i < sizeof keccak_vectors / sizeof keccak_vectors[0]; i++) {
        const struct kv *v = &keccak_vectors[i];
        hash(v->alg, out, v->outlen, m, v->inlen);
        if (!same_hex(out, v->outlen, v->hex)) {
            printf("  mismatch: %s, %zu bytes in\n", v->alg, v->inlen);
            ok = 0;
        }
    }
    check(ok, "SHA3-256/512 and SHAKE128/256 match hashlib at every length around the rate boundaries");

    /* FIPS 202 example values for "abc", typed in from the standard's examples (not from hashlib) */
    pnp_sha3_256(out, "abc", 3);
    check(same_hex(out, 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
          "SHA3-256(\"abc\") is FIPS 202's example value");

    /* the incremental interface, fed and drained in uneven pieces, gives the one-shot result */
    struct pnp_keccak s;
    pnp_shake128_init(&s);
    size_t steps[] = {1, 0, 166, 2, 300, 531};
    size_t off = 0;
    for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        pnp_keccak_absorb(&s, m + off, steps[i]);
        off += steps[i];
    }
    size_t got = 0, outs[] = {1, 167, 168, 64};
    for (size_t i = 0; i < 4; i++) {
        pnp_keccak_squeeze(&s, out2 + got, outs[i]);
        got += outs[i];
    }
    pnp_keccak_wipe(&s);
    pnp_shake128(out, 400, m, 1000);
    check(off == 1000 && got == 400 && !memcmp(out, out2, 400), "SHAKE128 in uneven pieces matches one-shot");
}

static void test_slhdsa(void)
{
    static uint8_t m[1000], sig[PNP_SLH_SIG], sig2[PNP_SLH_SIG];
    uint8_t want_sk[PNP_SLH_SK], sk[PNP_SLH_SK], pk[PNP_SLH_PK], ctx[255], h[32];
    msg(m, sizeof m);
    int keys_ok = 1, sigs_ok = 1, verify_ok = 1, reject_ok = 1;
    /* under the sanitizers (make sanitize) one vector is enough to find memory errors, and each signature takes
     * half a minute there */
    size_t nvec = getenv("PNP_SANITIZE") ? 1 : sizeof slh_vectors / sizeof slh_vectors[0];
    for (size_t i = 0; i < nvec; i++) {
        const struct slhv *v = &slh_vectors[i];
        size_t ctxlen = from_hex(ctx, sizeof ctx, v->ctx_hex);
        from_hex(want_sk, sizeof want_sk, v->sk_hex);
        /* key generation from OpenSSL's three seeds gives OpenSSL's PK.root */
        pnp_slh_keygen(pk, sk, want_sk);
        keys_ok &= !memcmp(sk, want_sk, PNP_SLH_SK) && !memcmp(pk, want_sk + 64, PNP_SLH_PK);
        /* the deterministic signature is OpenSSL's, byte for byte */
        sigs_ok &= pnp_slh_sign(sig, m, v->mlen, ctx, ctxlen, sk, NULL) == 0;
        pnp_sha3_256(h, sig, sizeof sig);
        sigs_ok &= same_hex(h, 32, v->sig_sha3);
        verify_ok &= pnp_slh_verify(sig, sizeof sig, m, v->mlen, ctx, ctxlen, pk);
        /* any change is rejected: a bit of the signature (R, FORS part, last hypertree layer), the message, the
         * context, the length, the key */
        size_t spots[] = {0, 40, PNP_SLH_SIG / 2, PNP_SLH_SIG - 1};
        for (size_t j = 0; j < 4; j++) {
            sig[spots[j]] ^= 0x10;
            reject_ok &= !pnp_slh_verify(sig, sizeof sig, m, v->mlen, ctx, ctxlen, pk);
            sig[spots[j]] ^= 0x10;
        }
        m[0] ^= 1;
        reject_ok &= !pnp_slh_verify(sig, sizeof sig, m, v->mlen, ctx, ctxlen, pk);
        m[0] ^= 1;
        reject_ok &= !pnp_slh_verify(sig, sizeof sig, m, v->mlen, ctx, ctxlen ? ctxlen - 1 : 1, pk);
        reject_ok &= !pnp_slh_verify(sig, sizeof sig - 1, m, v->mlen, ctx, ctxlen, pk);
        pk[PNP_SLH_PK - 1] ^= 1;
        reject_ok &= !pnp_slh_verify(sig, sizeof sig, m, v->mlen, ctx, ctxlen, pk);
    }
    check(keys_ok, "SLH-DSA key generation from OpenSSL's seeds gives OpenSSL's public key");
    check(sigs_ok, "SLH-DSA deterministic signatures are OpenSSL's, byte for byte (3 messages, 3 contexts)");
    check(verify_ok, "SLH-DSA verifies those signatures");
    check(reject_ok, "SLH-DSA rejects a changed signature, message, context, length or key");

    /* hedged signing (fresh randomness, the default): a different signature that still verifies. sig still holds
     * the last vector's deterministic signature (every flip above was undone), so only one more signing is needed */
    const struct slhv *last = &slh_vectors[nvec - 1];
    size_t lctx = from_hex(ctx, sizeof ctx, last->ctx_hex);
    from_hex(want_sk, sizeof want_sk, last->sk_hex);
    memcpy(sk, want_sk, PNP_SLH_SK);
    memcpy(pk, want_sk + 64, PNP_SLH_PK);
    uint8_t rnd[PNP_SLH_N];
    for (size_t i = 0; i < sizeof rnd; i++)
        rnd[i] = (uint8_t)(0xa5 ^ i);
    pnp_slh_sign(sig2, m, last->mlen, ctx, lctx, sk, rnd);
    check(memcmp(sig, sig2, PNP_SLH_N) && pnp_slh_verify(sig2, sizeof sig2, m, last->mlen, ctx, lctx, pk),
          "SLH-DSA hedged signature differs from the deterministic one and verifies");
    check(pnp_slh_sign(sig, m, 1, m, 256, sk, NULL) == -1 && !pnp_slh_verify(sig2, sizeof sig2, m, last->mlen, m, 256, pk),
          "SLH-DSA refuses a context over 255 bytes");
}

static void test_frodo(void)
{
    static uint8_t pk[PNP_FRODO_PK], sk[PNP_FRODO_SK], ct[PNP_FRODO_CT];
    uint8_t krnd[PNP_FRODO_KEYGEN_RND], ernd[PNP_FRODO_ENCAPS_RND], ss[PNP_FRODO_SS], ss2[PNP_FRODO_SS], h[32];
    int keys_ok = 1, ct_ok = 1, dec_ok = 1, rej_ok = 1;
    size_t n = sizeof frodo_vectors / sizeof frodo_vectors[0];
    for (size_t i = 0; i < n; i++) {
        const struct kemv *v = &frodo_vectors[i];
        keys_ok &= from_hex(krnd, sizeof krnd, v->keygen_rnd) == sizeof krnd;
        ct_ok &= from_hex(ernd, sizeof ernd, v->encaps_rnd) == sizeof ernd;
        pnp_frodo_keygen(pk, sk, krnd);
        pnp_sha3_256(h, pk, sizeof pk);
        keys_ok &= same_hex(h, 32, v->pk_sha3);
        pnp_sha3_256(h, sk, sizeof sk);
        keys_ok &= same_hex(h, 32, v->sk_sha3);
        pnp_frodo_encaps(ct, ss, pk, ernd);
        pnp_sha3_256(h, ct, sizeof ct);
        ct_ok &= same_hex(h, 32, v->ct_sha3) && same_hex(ss, sizeof ss, v->ss);
        pnp_frodo_decaps(ss2, ct, sk);
        dec_ok &= !memcmp(ss, ss2, sizeof ss);
        /* a flipped ciphertext bit gives liboqs's implicit-rejection secret, not the real one */
        ct[100] ^= 0x04;
        pnp_frodo_decaps(ss2, ct, sk);
        ct[100] ^= 0x04;
        rej_ok &= same_hex(ss2, sizeof ss2, v->ss_reject) && memcmp(ss, ss2, sizeof ss);
        /* so does a flipped bit in c2 and in the salt (each is checked by the re-encryption, or hashed into ss) */
        size_t spots[] = {PNP_FRODO_CT - 64 - 1, PNP_FRODO_CT - 1};
        for (size_t j = 0; j < 2; j++) {
            ct[spots[j]] ^= 1;
            pnp_frodo_decaps(ss2, ct, sk);
            ct[spots[j]] ^= 1;
            rej_ok &= memcmp(ss, ss2, sizeof ss) != 0;
        }
    }
    check(keys_ok, "FrodoKEM-1344-SHAKE key pairs match liboqs's from the same random bytes");
    check(ct_ok, "FrodoKEM-1344-SHAKE ciphertexts and shared secrets match liboqs's");
    check(dec_ok, "FrodoKEM-1344-SHAKE decapsulation gives the shared secret back");
    check(rej_ok, "FrodoKEM-1344-SHAKE rejects a changed ciphertext (liboqs's implicit-rejection secret)");
}

static void test_mlkem(void)
{
    uint8_t pk[PNP_MLKEM_PK], sk[PNP_MLKEM_SK], ct[PNP_MLKEM_CT], seed[PNP_MLKEM_KEYGEN_RND];
    uint8_t ernd[PNP_MLKEM_ENCAPS_RND], ss[PNP_MLKEM_SS], ss2[PNP_MLKEM_SS], h[32];
    check(pnp_mlkem_check_tables() == 0, "ML-KEM's NTT tables match their definition, and its reduction matches % below 2^24");

    int keys_ok = 1, ct_ok = 1, dec_ok = 1, rej_ok = 1;
    for (size_t i = 0; i < sizeof mlkem_vectors / sizeof mlkem_vectors[0]; i++) {
        const struct kemv *v = &mlkem_vectors[i];
        keys_ok &= from_hex(seed, sizeof seed, v->keygen_rnd) == sizeof seed;
        ct_ok &= from_hex(ernd, sizeof ernd, v->encaps_rnd) == sizeof ernd;
        pnp_mlkem_keygen(pk, sk, seed);
        pnp_sha3_256(h, pk, sizeof pk);
        keys_ok &= same_hex(h, 32, v->pk_sha3);
        pnp_sha3_256(h, sk, sizeof sk);
        keys_ok &= same_hex(h, 32, v->sk_sha3);
        ct_ok &= pnp_mlkem_encaps(ct, ss, pk, ernd) == 0;
        pnp_sha3_256(h, ct, sizeof ct);
        ct_ok &= same_hex(h, 32, v->ct_sha3) && same_hex(ss, sizeof ss, v->ss);
        dec_ok &= pnp_mlkem_decaps(ss2, ct, sk) == 0 && !memcmp(ss, ss2, sizeof ss);
        ct[100] ^= 0x04;
        pnp_mlkem_decaps(ss2, ct, sk);
        ct[100] ^= 0x04;
        rej_ok &= same_hex(ss2, sizeof ss2, v->ss_reject) && memcmp(ss, ss2, sizeof ss);
        ct[PNP_MLKEM_CT - 1] ^= 0x80; /* the last bit of c2 */
        pnp_mlkem_decaps(ss2, ct, sk);
        ct[PNP_MLKEM_CT - 1] ^= 0x80;
        rej_ok &= memcmp(ss, ss2, sizeof ss) != 0;
    }
    check(keys_ok, "ML-KEM-1024 key pairs match liboqs's from the same random bytes");
    check(ct_ok, "ML-KEM-1024 ciphertexts and shared secrets match liboqs's");
    check(dec_ok, "ML-KEM-1024 decapsulation gives the shared secret back");
    check(rej_ok, "ML-KEM-1024 rejects a changed ciphertext (liboqs's implicit-rejection secret)");

    /* OpenSSL: the same keys from the same seed, and its own (randomly made) ciphertexts decapsulate */
    int ossl_keys = 1, ossl_dec = 1;
    for (size_t i = 0; i < sizeof mlkem_openssl / sizeof mlkem_openssl[0]; i++) {
        const struct mlkv *v = &mlkem_openssl[i];
        from_hex(seed, sizeof seed, v->seed);
        pnp_mlkem_keygen(pk, sk, seed);
        pnp_sha3_256(h, sk, sizeof sk);
        ossl_keys &= same_hex(h, 32, v->dk_sha3);
        pnp_sha3_256(h, pk, sizeof pk);
        ossl_keys &= same_hex(h, 32, v->ek_sha3);
        ossl_dec &= from_hex(ct, sizeof ct, v->ct) == sizeof ct;
        ossl_dec &= pnp_mlkem_decaps(ss2, ct, sk) == 0 && same_hex(ss2, sizeof ss2, v->ss);
    }
    check(ossl_keys, "ML-KEM-1024 key pairs match OpenSSL's from the same seed");
    check(ossl_dec, "ML-KEM-1024 decapsulates OpenSSL's ciphertexts to OpenSSL's shared secrets");

    /* the key checks of FIPS 203 sections 7.2 and 7.3 */
    pk[0] = 0xff; /* first coefficient 0x?ff with the next nibble: make it 4095, above q */
    pk[1] |= 0x0f;
    check(pnp_mlkem_encaps(ct, ss, pk, ernd) == -1, "ML-KEM-1024 refuses an encapsulation key with a coefficient >= q");
    sk[PNP_MLKEM_SK - 64] ^= 1; /* a bit of the stored H(ek) */
    check(pnp_mlkem_decaps(ss2, ct, sk) == -1, "ML-KEM-1024 refuses a decapsulation key whose H(ek) doesn't match");
}

/* hands out a vector's encapsulation bytes in order, as liboqs's randombytes did */
struct fixed_rnd {
    const uint8_t *p;
    size_t left;
    int overrun;
};

static void fixed_rnd(void *ctx, uint8_t *out, size_t n)
{
    struct fixed_rnd *f = ctx;
    if (n > f->left) {
        f->overrun = 1;
        memset(out, 0, n);
        return;
    }
    memcpy(out, f->p, n);
    f->p += n;
    f->left -= n;
}

static void test_mceliece(void)
{
    uint8_t *pk = malloc(PNP_MCE_PK), *ernd = malloc(4096), sk[PNP_MCE_SK], ct[PNP_MCE_CT], want_ct[PNP_MCE_CT];
    uint8_t seed[PNP_MCE_SEED], head[40 + 256], ss[PNP_MCE_SS], ss2[PNP_MCE_SS], h[32];
    if (!pk || !ernd) {
        check(0, "Classic McEliece test memory");
        return;
    }
    int keys_ok = 1, ct_ok = 1, dec_ok = 1, rej_ok = 1;
    /* one vector under the sanitizers: key generation takes far longer there */
    size_t n = getenv("PNP_SANITIZE") ? 1 : sizeof mce_vectors / sizeof mce_vectors[0];
    for (size_t i = 0; i < n; i++) {
        const struct mcev *v = &mce_vectors[i];
        keys_ok &= from_hex(seed, sizeof seed, v->keygen_rnd) == sizeof seed;
        size_t elen = from_hex(ernd, 4096, v->encaps_rnd);
        keys_ok &= pnp_mce_keygen(pk, sk, seed) == 0;
        pnp_sha3_256(h, pk, PNP_MCE_PK);
        keys_ok &= same_hex(h, 32, v->pk_sha3);
        /* the parts pnp's private key shares with the specification's: delta, c, g, then s */
        keys_ok &= from_hex(head, sizeof head, v->sk_head) == sizeof head && !memcmp(sk, head, sizeof head);
        pnp_sha3_256(h, sk + PNP_MCE_SK - 1024, 1024);
        keys_ok &= same_hex(h, 32, v->sk_s_sha3);
        struct fixed_rnd fr = {ernd, elen, 0};
        pnp_mce_encaps(ct, ss, pk, fixed_rnd, &fr);
        ct_ok &= !fr.overrun && fr.left == 0; /* every redraw liboqs made, and no more */
        ct_ok &= from_hex(want_ct, sizeof want_ct, v->ct) == sizeof want_ct && !memcmp(ct, want_ct, sizeof ct);
        ct_ok &= same_hex(ss, sizeof ss, v->ss);
        pnp_mce_decaps(ss2, ct, sk);
        dec_ok &= !memcmp(ss, ss2, sizeof ss);
        ct[100] ^= 0x04;
        pnp_mce_decaps(ss2, ct, sk);
        ct[100] ^= 0x04;
        rej_ok &= same_hex(ss2, sizeof ss2, v->ss_reject) && memcmp(ss, ss2, sizeof ss);
    }
    check(keys_ok, "Classic McEliece 8192128 public keys (and shared private-key parts) match liboqs's");
    check(ct_ok, "Classic McEliece 8192128 ciphertexts and shared secrets match liboqs's, redraws included");
    check(dec_ok, "Classic McEliece 8192128 decapsulation decodes the error vector back");
    check(rej_ok, "Classic McEliece 8192128 rejects a changed ciphertext (liboqs's implicit-rejection secret)");
    free(pk);
    free(ernd);
}


/* ---- Remote v2: SHA-512, X25519, Ed25519, fingerprint words */

static void test_sha512(void)
{
    static uint8_t m[1000];
    uint8_t out[64];
    int ok = 1;
    msg(m, sizeof m);
    for (size_t i = 0; i < sizeof sha512_vectors / sizeof sha512_vectors[0]; i++) {
        pnp_sha512(out, m, sha512_vectors[i].len);
        ok &= same_hex(out, 64, sha512_vectors[i].hex);
    }
    struct pnp_sha512 s; /* in pieces of every size up to 200, the same */
    for (size_t step = 1; step <= 200 && ok; step += 13) {
        pnp_sha512_init(&s);
        for (size_t at = 0; at < 1000; at += step)
            pnp_sha512_update(&s, m + at, 1000 - at < step ? 1000 - at : step);
        pnp_sha512_final(&s, out);
        ok &= same_hex(out, 64, sha512_vectors[sizeof sha512_vectors / sizeof sha512_vectors[0] - 1].hex);
    }
    pnp_sha512(out, "abc", 3); /* FIPS 180-4's example (NIST's SHA_All examples) */
    ok &= same_hex(out, 64, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
                            "454d4423643ce80e2a9ac94fa54ca49f");
    check(ok, "SHA-512 matches hashlib and FIPS 180-4's example, whole and in pieces");
}

static void test_x25519(void)
{
    uint8_t k[32], u[32], out[32], pk[32];
    int ok = 1;
    /* RFC 7748 section 5.2 */
    from_hex(k, 32, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    from_hex(u, 32, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    ok &= pnp_x25519(out, k, u) == 0 && same_hex(out, 32, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    from_hex(k, 32, "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    from_hex(u, 32, "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    ok &= pnp_x25519(out, k, u) == 0 && same_hex(out, 32, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac"
                                                         "7957");
    check(ok, "X25519 matches RFC 7748 section 5.2's two vectors");
    uint8_t a[32] = {9}, b[32] = {9}, t[32];
    for (int i = 0; i < 1000; i++) { /* RFC 7748's iterated test: k, u = X25519(k, u), k */
        pnp_x25519(t, a, b);
        memcpy(b, a, 32);
        memcpy(a, t, 32);
    }
    check(same_hex(a, 32, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"),
          "X25519 matches RFC 7748's 1,000-iteration test");
    /* RFC 7748 section 6.1: Alice's and Bob's keys and their shared secret */
    from_hex(k, 32, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    pnp_x25519_base(pk, k);
    ok = same_hex(pk, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    from_hex(u, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    ok &= pnp_x25519(out, k, u) == 0 && same_hex(out, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    for (size_t i = 0; i < sizeof x25519_vectors / sizeof x25519_vectors[0]; i++) {
        const struct x25519v *v = &x25519_vectors[i];
        from_hex(k, 32, v->sk), from_hex(u, 32, v->peer);
        pnp_x25519_base(pk, k);
        ok &= same_hex(pk, 32, v->pk) && pnp_x25519(out, k, u) == 0 && same_hex(out, 32, v->shared);
    }
    check(ok, "X25519 public keys and shared secrets match RFC 7748 section 6.1 and the cryptography package");
    /* low order (on the curve or its twist): every shared secret zero, refused (RFC 7748 6.1's check) */
    static const char *const low[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    };
    ok = 1;
    for (size_t i = 0; i < sizeof low / sizeof *low; i++) {
        from_hex(u, 32, low[i]);
        ok &= pnp_x25519_low_order(u) && pnp_x25519(out, k, u) < 0;
    }
    from_hex(u, 32, x25519_vectors[0].peer);
    ok &= !pnp_x25519_low_order(u);
    check(ok, "X25519 refuses the low-order points (an all-zero shared secret), and only those");
}

static void test_ed25519(void)
{
    uint8_t seed[32], pk[32], sig[64], want[64], m[1000];
    int ok = 1;
    msg(m, sizeof m);
    /* RFC 8032 section 7.1, tests 1 and 2 */
    from_hex(seed, 32, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    pnp_ed25519_pub(pk, seed);
    ok &= same_hex(pk, 32, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    pnp_ed25519_sign(sig, (const uint8_t *)"", 0, seed);
    ok &= same_hex(sig, 64, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
                            "d25bf5f0595bbe24655141438e7a100b");
    ok &= pnp_ed25519_verify(sig, (const uint8_t *)"", 0, pk);
    from_hex(seed, 32, "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    pnp_ed25519_pub(pk, seed);
    ok &= same_hex(pk, 32, "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    pnp_ed25519_sign(sig, (const uint8_t *)"\x72", 1, seed);
    ok &= same_hex(sig, 64, "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
                            "387b2eaeb4302aeeb00d291612bb0c00");
    check(ok, "Ed25519 matches RFC 8032 section 7.1's tests 1 and 2");
    int sig_ok = 1, rej = 1;
    for (size_t i = 0; i < sizeof ed25519_vectors / sizeof ed25519_vectors[0]; i++) {
        const struct edv *v = &ed25519_vectors[i];
        from_hex(seed, 32, v->seed);
        pnp_ed25519_pub(pk, seed);
        sig_ok &= same_hex(pk, 32, v->pk);
        pnp_ed25519_sign(sig, m, v->mlen, seed);
        sig_ok &= same_hex(sig, 64, v->sig) && pnp_ed25519_verify(sig, m, v->mlen, pk);
        sig[5] ^= 1; /* a changed R, S, message or key: refused */
        rej &= !pnp_ed25519_verify(sig, m, v->mlen, pk);
        sig[5] ^= 1, sig[40] ^= 1;
        rej &= !pnp_ed25519_verify(sig, m, v->mlen, pk);
        sig[40] ^= 1;
        if (v->mlen) {
            m[0] ^= 1;
            rej &= !pnp_ed25519_verify(sig, m, v->mlen, pk);
            m[0] ^= 1;
        }
        pk[3] ^= 1;
        rej &= !pnp_ed25519_verify(sig, m, v->mlen, pk);
        pk[3] ^= 1;
        from_hex(want, 64, v->sig_s_plus_l); /* the same signature with S + L: valid in the equation, refused */
        rej &= !pnp_ed25519_verify(want, m, v->mlen, pk);
    }
    check(sig_ok, "Ed25519 keys and signatures match the cryptography package's, and verify");
    check(rej, "Ed25519 refuses a changed R, S, message or key, and S not below L (malleability)");
    /* strictness: A = the identity, R = the identity, S = 0 satisfies [S]B = R + [k]A for every message; it must
     * be refused for A's small order, and with A written non-canonically (y = p + 1) for its encoding. Other small-
     * order encodings of A too. */
    uint8_t id_sig[64] = {1}, a[32];
    static const char *const small[] = {
        "0100000000000000000000000000000000000000000000000000000000000000", /* the identity */
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", /* y = -1, order 2 */
        "0000000000000000000000000000000000000000000000000000000000000000", /* y = 0, order 4 */
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", /* order 8 */
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", /* order 8 */
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", /* the identity, y = p + 1 */
    };
    ok = 1;
    for (size_t i = 0; i < sizeof small / sizeof *small; i++) {
        from_hex(a, 32, small[i]);
        ok &= !pnp_ed25519_verify(id_sig, m, 10, a);
    }
    check(ok, "Ed25519 refuses a public key of small order, or written non-canonically (strict verification)");
}

/* What Ed25519 signing leaves on the stack: a stretch of it below this frame, copied after each of three signatures of
 * one message (key 1, key 1 again, key 2). A byte the same after both key-1 signatures and different after key 2's is
 * a leftover that depends on the key (signing is deterministic, so nothing else changes between the runs). Not under
 * AddressSanitizer, which keeps its own bookkeeping on the stack. */
#define SNAP (32 << 10)
static __attribute__((noinline)) void sign_snap(uint8_t *snap, const uint8_t seed[32])
{
    uint8_t sig[64];
    pnp_ed25519_sign(sig, (const uint8_t *)"stack", 5, seed);
    volatile uint8_t *top = (volatile uint8_t *)__builtin_frame_address(0) - 512 - SNAP;
    for (size_t i = 0; i < SNAP; i++)
        snap[i] = top[i];
}

static void test_ed25519_stack(void)
{
#if defined(__SANITIZE_ADDRESS__)
    printf("SKIP Ed25519's stack check (AddressSanitizer)\n");
#else
    uint8_t *a = malloc(SNAP), *b = malloc(SNAP), *c = malloc(SNAP), s1[32], s2[32];
    if (!a || !b || !c)
        exit(1);
    memset(s1, 0x11, sizeof s1);
    memset(s2, 0x22, sizeof s2);
    sign_snap(a, s1);
    sign_snap(b, s1);
    sign_snap(c, s2);
    size_t n = 0, touched = 0;
    for (size_t i = 0; i < SNAP; i++)
        n += a[i] == b[i] && a[i] != c[i], touched += a[i] != 0;
    printf("Ed25519 signing: %zu key-dependent bytes left on the stack (%zu non-zero bytes looked at)\n", n, touched);
    check(n == 0 && touched > 0, "Ed25519 signing leaves no byte on the stack that depends on the key");
    free(a), free(b), free(c);
#endif
}

/* n copies of word w, separated by spaces */
static void repeat(char *out, const char *w, int n)
{
    out[0] = 0;
    for (int i = 0; i < n; i++)
        strcat(strcat(out, i ? " " : ""), w);
}

static void test_words(void)
{
    uint8_t fp[RS_FP_LEN], back[RS_FP_LEN];
    char w[RS_WORDS_MAX], err[256], shout[RS_WORDS_MAX + 64];
    int ok = 1;
    for (size_t i = 0; i < sizeof words_vectors / sizeof words_vectors[0]; i++) {
        from_hex(fp, RS_FP_LEN, words_vectors[i].fp);
        rs_fp_words(fp, w);
        ok &= !strcmp(w, words_vectors[i].words);
        ok &= rs_fp_parse(w, back, err, sizeof err) == 0 && !memcmp(back, fp, RS_FP_LEN);
        ok &= rs_fp_parse(words_vectors[i].fp, back, err, sizeof err) == 0 && !memcmp(back, fp, RS_FP_LEN);
        size_t j = 0; /* capitals and line breaks are fine */
        for (const char *p = w; *p; p++, j++)
            shout[j] = *p == ' ' ? (j % 3 ? '\n' : ' ') : (char)(*p >= 'a' && *p <= 'z' ? *p - 32 : *p);
        shout[j] = 0;
        ok &= rs_fp_parse(shout, back, err, sizeof err) == 0 && !memcmp(back, fp, RS_FP_LEN);
    }
    check(ok, "fingerprint words match their definition (40 words, base 7776, big-endian), and read back in hex or "
              "words");
    char many[RS_WORDS_MAX + 64];
    ok = rs_fp_parse("abacus", back, err, sizeof err) < 0; /* too few, too many, a word not in the list, too large */
    repeat(many, "abacus", 39);
    ok &= rs_fp_parse(many, back, err, sizeof err) < 0;
    repeat(many, "abacus", 41);
    ok &= rs_fp_parse(many, back, err, sizeof err) < 0;
    repeat(many, "abacus", 39);
    strcat(many, " zebraa");
    ok &= rs_fp_parse(many, back, err, sizeof err) < 0;
    repeat(many, "zoom", 40);
    ok &= rs_fp_parse(many, back, err, sizeof err) < 0;
    repeat(many, "abacus", 20); /* the old 20-word form */
    ok &= rs_fp_parse(many, back, err, sizeof err) < 0;
    ok &= rs_fp_parse("00ff", back, err, sizeof err) < 0;
    ok &= rs_fp_parse("0000000000000000000000000000000000000000000000000000000000000000", back, err, sizeof err) < 0;
    check(ok, "fingerprint words: too few (or the old 20), too many, unknown or too large refused; 64 hex digits too");
}

/* Remote v2's fingerprint (SHAKE256 || SHA-512 halves) and composite signatures (remote.c) */
static void test_composite(void)
{
    int ok = 1;
    for (size_t i = 0; i < sizeof fp_vectors / sizeof fp_vectors[0]; i++) {
        uint8_t pk[PNP_SLH_PK], ed[PNP_ED_PK], fp[RM_FP_LEN];
        from_hex(pk, sizeof pk, fp_vectors[i].slh_pk);
        from_hex(ed, sizeof ed, fp_vectors[i].ed_pk);
        rm_fingerprint2(pk, ed, fp);
        ok &= same_hex(fp, RM_FP_LEN, fp_vectors[i].fp);
    }
    check(ok, "v2 fingerprint = SHAKE256(I, 32) || SHA-512(I)[0..32], as hashlib computes it");
    ok = 1;
    for (size_t i = 0; i < sizeof dg_vectors / sizeof dg_vectors[0]; i++) {
        uint8_t m[1000], d[RM_DG];
        struct rm_dg g;
        msg(m, dg_vectors[i].len);
        rm_dg(d, m, dg_vectors[i].len);
        ok &= same_hex(d, RM_DG, dg_vectors[i].hex);
        rm_dg_init(&g); /* in pieces, as files are hashed */
        for (size_t at = 0; at < dg_vectors[i].len; at += 50)
            rm_dg_update(&g, m + at, dg_vectors[i].len - at < 50 ? dg_vectors[i].len - at : 50);
        rm_dg_final(&g, d);
        ok &= same_hex(d, RM_DG, dg_vectors[i].hex);
    }
    check(ok, "composite digests D = SHA3-512 || SHA-512, whole and in pieces, as hashlib computes them");

    /* a signature made by hand from docs/remote-format.md's description verifies; Ed25519 over the SHA3-512 digest
     * alone (as before 0.1.1-alpha.14), or a D differing only in its SHA-512 half, doesn't */
    static const char ctx[] = "PNP Remote signature v2", pre[] = "PNP composite v2";
    uint8_t seeds[3 * PNP_SLH_N], pk[PNP_SLH_PK], sk[PNP_SLH_SK], eseed[32], epk[32], m[100], d[RM_DG];
    static uint8_t sig[RM_CSIG];
    for (size_t i = 0; i < sizeof seeds; i++)
        seeds[i] = (uint8_t)(i * 13 + 1);
    for (size_t i = 0; i < sizeof eseed; i++)
        eseed[i] = (uint8_t)(i * 29 + 5);
    pnp_slh_keygen(pk, sk, seeds);
    pnp_ed25519_pub(epk, eseed);
    msg(m, sizeof m);
    rm_dg(d, m, sizeof m);
    pnp_slh_sign(sig + PNP_ED_SIG, d, 64, (const uint8_t *)ctx, sizeof ctx - 1, sk, NULL);
    uint8_t em[sizeof pre + 1 + sizeof ctx + RM_DG];
    size_t n = sizeof pre - 1;
    memcpy(em, pre, n);
    em[n++] = (uint8_t)(sizeof ctx - 1);
    memcpy(em + n, ctx, sizeof ctx - 1);
    n += sizeof ctx - 1;
    memcpy(em + n, d, RM_DG);
    pnp_ed25519_sign(sig, em, n + RM_DG, eseed);
    ok = rm_cverify(sig, ctx, d, pk, epk) == 1;
    check(ok, "a composite signature built from its description verifies (Ed25519 over both digests)");
    pnp_ed25519_sign(sig, em, n + 64, eseed); /* the old form: Ed25519 over the SHA3-512 digest only */
    ok = rm_cverify(sig, ctx, d, pk, epk) == 0;
    pnp_ed25519_sign(sig, em, n + RM_DG, eseed);
    d[100] ^= 1; /* the SHA-512 half alone differs: the SLH-DSA half still verifies, Ed25519's doesn't */
    ok &= pnp_slh_verify(sig + PNP_ED_SIG, PNP_SLH_SIG, d, 64, (const uint8_t *)ctx, sizeof ctx - 1, pk) == 1;
    ok &= rm_cverify(sig, ctx, d, pk, epk) == 0;
    check(ok, "a composite whose Ed25519 half signs the SHA3-512 digest alone is refused, and so is a changed "
              "SHA-512 digest");
    explicit_bzero(sk, sizeof sk);
}

static void pat(uint8_t *b, size_t n, unsigned a, unsigned c)
{
    for (size_t i = 0; i < n; i++)
        b[i] = (uint8_t)(i * a + c);
}

/* Remote's two layers (rlayer.c): both combiners, the outer keystream and keyed BLAKE2b, against hashlib working from
 * their descriptions (tests/remote_vectors.py). A combiner that dropped or mis-sized an input would still decrypt its
 * own packages; these catch it. */
static void test_layers(void)
{
    static uint8_t hdr[RM2_PKG_HDR];
    uint8_t pkh[96], ss[5][32], k[RL_IKEYS];
    msg(hdr, sizeof hdr);
    pat(pkh, sizeof pkh, 11, 5);
    static const unsigned ab[2][5][2] = {{{1, 0}, {1, 32}, {3, 1}, {5, 9}, {13, 2}},
                                         {{17, 4}, {19, 6}, {23, 8}, {29, 10}, {31, 12}}};
    int ok_i = 1, ok_o = 1;
    for (int c = 0; c < 2; c++) {
        for (int j = 0; j < 5; j++)
            pat(ss[j], 32, ab[c][j][0], ab[c][j][1]);
        ok_i &= rl_combine_inner(k, ss[0], ss[1], hdr, pkh) == 0 && same_hex(k, RL_IKEYS, layer_vectors[c].inner);
        rl_combine_outer(k, ss[2], ss[3], hdr, pkh, ss[4]);
        ok_o &= same_hex(k, RL_OKEYS, layer_vectors[c].outer);
    }
    check(ok_i, "inner combiner: SHAKE256(\"PNP Remote v2 inner\" || FrodoKEM || ML-KEM || header || their pkh), the MAC "
                "keys' top bits cleared, as hashlib computes it");
    check(ok_o, "outer combiner: keyed BLAKE2b keys from BLAKE2b-512(\"PNP Remote v2 outer\" || McEliece || X25519 || "
                "header || pkh || X25519 key), as hashlib computes it");
    /* the combiners use every input: one bit of any changes the keys */
    uint8_t k0[RL_IKEYS], k1[RL_IKEYS];
    int ok = 1;
    for (int j = 0; j < 5; j++)
        pat(ss[j], 32, ab[0][j][0], ab[0][j][1]);
    rl_combine_inner(k0, ss[0], ss[1], hdr, pkh);
    for (int which = 0; which < 4; which++) {
        uint8_t *b = which == 0 ? ss[0] + 31 : which == 1 ? ss[1] : which == 2 ? hdr + RM2_PKG_HDR - 1 : pkh + 95;
        *b ^= 1;
        rl_combine_inner(k1, ss[0], ss[1], hdr, pkh);
        ok &= memcmp(k0, k1, RL_IKEYS) != 0;
        *b ^= 1;
    }
    rl_combine_outer(k0, ss[2], ss[3], hdr, pkh, ss[4]);
    for (int which = 0; which < 5; which++) {
        uint8_t *b = which < 2 ? ss[2 + which] + 31 : which == 2 ? hdr : which == 3 ? pkh + 31 : ss[4] + 31;
        *b ^= 1;
        rl_combine_outer(k1, ss[2], ss[3], hdr, pkh, ss[4]);
        ok &= memcmp(k0, k1, RL_OKEYS) != 0;
        *b ^= 1;
    }
    check(ok, "each combiner's key changes with one bit of any of its inputs (both secrets, header, pkh, X25519 key)");

    uint8_t key[64], out[64];
    pat(key, 32, 37, 1);
    ok = 1;
    for (size_t i = 0; i < sizeof oblock_vectors / sizeof oblock_vectors[0]; i++) {
        rl_outer_block(out, key, (uint8_t)oblock_vectors[i].nonce, oblock_vectors[i].ctr);
        ok &= same_hex(out, 64, oblock_vectors[i].hex);
    }
    check(ok, "outer keystream blocks: keyed BLAKE2b-512(key, nonce || LE64(counter)), counters past 2^32 too");
    ok = 1;
    static uint8_t m[1000];
    msg(m, sizeof m);
    for (size_t i = 0; i < sizeof keyed_vectors / sizeof keyed_vectors[0]; i++) {
        const struct keyedv *v = &keyed_vectors[i];
        struct pnp_blake2b s, t;
        pat(key, v->keylen, 41, 7);
        pnp_blake2b_init_key(&s, v->outlen, key, v->keylen);
        t = s;
        pnp_blake2b_update(&s, m, v->len);
        pnp_blake2b_final(&s, out);
        ok &= same_hex(out, v->outlen, v->hex);
        if (v->len) { /* the key block compressed first, as the outer keystream does */
            pnp_blake2b_key_block(&t);
            for (size_t at = 0; at < v->len; at += 100)
                pnp_blake2b_update(&t, m + at, v->len - at < 100 ? v->len - at : 100);
            pnp_blake2b_final(&t, out);
            ok &= same_hex(out, v->outlen, v->hex);
        } else {
            explicit_bzero(&t, sizeof t);
        }
    }
    check(ok, "keyed BLAKE2b (RFC 7693), with and without the key block compressed first, as hashlib computes it");
}

int main(void)
{
    test_sha512();
    test_x25519();
    test_ed25519();
    test_ed25519_stack();
    test_words();
    test_composite();
    test_layers();
    test_mceliece();
    test_mlkem();
    test_frodo();
    test_keccak();
    test_slhdsa();
    return fails;
}
