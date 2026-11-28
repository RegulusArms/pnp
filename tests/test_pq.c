/* Unit tests of PNP Remote's primitives (todo/pubkey.md): SHA-3/SHAKE, SLH-DSA, FrodoKEM, ML-KEM and Classic McEliece. Expected values come
 * from implementations independent of pnp's C code (tests/pq_vectors.py writes tests/pq_vectors.h: hashlib,
 * OpenSSL 3.5; tests/oqs_vectors.c writes tests/oqs_vectors.h: liboqs) and from FIPS 202's published examples. Prints PASS/FAIL lines; exits with the number of failures. */
#define _GNU_SOURCE
#include "keccak.h"
#include "frodo.h"
#include "mceliece.h"
#include "mlkem.h"
#include "slhdsa.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "oqs_vectors.h"
#include "pq_vectors.h"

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

int main(void)
{
    test_mceliece();
    test_mlkem();
    test_frodo();
    test_keccak();
    test_slhdsa();
    return fails;
}
