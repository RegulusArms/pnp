/* Unit tests of PNP Remote's primitives: SHA-3/SHAKE, SHA-512/SHA-384, SLH-DSA, ML-DSA-87, P-384 (ECDH, ECDSA),
 * FrodoKEM, ML-KEM, Classic McEliece and Streamlined NTRU Prime; and Remote's fingerprints (and their words), digests,
 * composite signatures and layer combiners. Expected values come from implementations independent of pnp's C code
 * (tests/pq_vectors.py writes tests/pq_vectors.h: hashlib, OpenSSL 3.5; tests/oqs_vectors.c writes tests/oqs_vectors.h:
 * liboqs; tests/p384_mldsa_vectors.py writes tests/p384_mldsa_vectors.h: hashlib, cryptography, OpenSSL 3.5;
 * tests/remote_vectors.py writes tests/remote_vectors.h: hashlib, for SHA-512, the fingerprint, the digests, the two
 * layers' combiners and the outer keystream) and from FIPS 180-4's, FIPS 202's, RFC 4231's and RFC 6979's published
 * examples. Prints PASS/FAIL lines; exits with the number of failures. */
#define _GNU_SOURCE
#include "keccak.h"
#include "mldsa.h"
#include "p384.h"
#include "sntrup.h"
#include "frodo.h"
#include "mceliece.h"
#include "mlkem.h"
#include "hqc.h"
#include "remote.h"
#include "rlayer.h"
#include "blake2b.h"
#include "sha512.h"
#include "slhdsa.h"
#include "words.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "oqs_vectors.h"
#include "p384_mldsa_vectors.h"
#include "pq_vectors.h"
#include "remote_vectors.h"
#include "hqc_vectors.h"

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

/* HQC-256 against the HQC team's reference implementation v5.1.0 (tests/hqc_vectors.py): its 100 known-answer
 * vectors, the implicit-rejection key computed independently with hashlib, and its Reed-Solomon vectors, corrupted
 * words beyond the code's capacity included (where a decoder that differs in any step would give another answer) */
static void test_hqc(void)
{
    static uint8_t pk[PNP_HQC_PK], ct[PNP_HQC_CT];
    uint8_t sk[PNP_HQC_SK], rnd[PNP_HQC_ENCAPS_RND], ss[PNP_HQC_SS], ss2[PNP_HQC_SS], h[32];
    check(pnp_hqc_check_tables() == 0, "HQC's GF(2^8) has alpha of order 255, and its Reed-Solomon generator polynomial is (X + alpha)...(X + alpha^58)");

    int enc_ok = 1, dec_ok = 1;
    for (size_t i = 0; i < sizeof hqc_rs_vectors / sizeof hqc_rs_vectors[0]; i++) {
        const struct rsv *v = &hqc_rs_vectors[i];
        uint8_t msg[32], cw[90], bad[90], out[32];
        from_hex(msg, sizeof msg, v->msg);
        from_hex(bad, sizeof bad, v->bad);
        pnp_hqc_rs_encode(cw, msg);
        enc_ok &= same_hex(cw, sizeof cw, v->cw);
        pnp_hqc_rs_decode(out, bad);
        dec_ok &= same_hex(out, sizeof out, v->dec);
    }
    check(enc_ok, "HQC's Reed-Solomon encoder matches the reference implementation's codewords");
    check(dec_ok, "HQC's Reed-Solomon decoder matches the reference implementation's, beyond t errors too");

    int keys_ok = 1, ct_ok = 1, back_ok = 1, rej_ok = 1;
    for (size_t i = 0; i < sizeof hqc_vectors / sizeof hqc_vectors[0]; i++) {
        const struct hqcv *v = &hqc_vectors[i];
        keys_ok &= from_hex(rnd, PNP_HQC_KEYGEN_RND, v->sk) == PNP_HQC_KEYGEN_RND;
        keys_ok &= pnp_hqc_keygen(pk, sk, rnd) == 0 && same_hex(sk, sizeof sk, v->sk);
        pnp_sha3_256(h, pk, sizeof pk);
        keys_ok &= same_hex(h, 32, v->pkh) && pnp_hqc_pk_ok(pk);
        ct_ok &= from_hex(rnd, 32, v->m) == 32 && from_hex(rnd + 32, 16, v->salt) == 16;
        ct_ok &= pnp_hqc_encaps(ct, ss, pk, rnd) == 0;
        pnp_sha3_256(h, ct, sizeof ct);
        ct_ok &= same_hex(h, 32, v->cth) && same_hex(ss, sizeof ss, v->ss);
        back_ok &= pnp_hqc_decaps(ss2, ct, sk) == 0 && !memcmp(ss, ss2, sizeof ss);
        ct[7205] ^= 1; /* the first bit of v */
        pnp_hqc_decaps(ss2, ct, sk);
        ct[7205] ^= 1;
        rej_ok &= same_hex(ss2, sizeof ss2, v->rej);
        if (i < 4) { /* a changed u, salt, a bit of u above n (which the multiplication drops), or v's last bit (the
                      * decoder corrects it, so only comparing the whole re-encryption catches it) */
            size_t at[] = {0, PNP_HQC_CT - 1, 7204, PNP_HQC_CT - 17};
            uint8_t bit[] = {0x01, 0x80, 0x80, 0x80};
            for (int j = 0; j < 4; j++) {
                ct[at[j]] ^= bit[j];
                pnp_hqc_decaps(ss2, ct, sk);
                ct[at[j]] ^= bit[j];
                rej_ok &= memcmp(ss, ss2, sizeof ss) != 0;
            }
        }
    }
    check(keys_ok, "HQC-256 key pairs match the reference implementation's from the same seed_KEM");
    check(ct_ok, "HQC-256 ciphertexts and shared secrets match the reference implementation's from the same m and salt");
    check(back_ok, "HQC-256 decapsulation gives the shared secret back");
    check(rej_ok, "HQC-256 rejects a changed ciphertext with J(H(ek) || sigma || c), computed independently");

    pk[PNP_HQC_PK - 1] |= 0x20; /* a padding bit above n */
    check(!pnp_hqc_pk_ok(pk) && pnp_hqc_encaps(ct, ss, pk, rnd) == -1,
          "HQC-256 refuses an encapsulation key with a padding bit set (pnp's own check)");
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


/* ---- Remote: SHA-512, SHA-384, P-384, ML-DSA-87, sntrup, fingerprint words */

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

static void test_sha384(void)
{
    static uint8_t m[1000], key[300];
    uint8_t out[48];
    int ok = 1;
    msg(m, sizeof m);
    for (size_t i = 0; i < sizeof sha384_vectors / sizeof sha384_vectors[0]; i++) {
        pnp_sha384(out, m, sha384_vectors[i].len);
        ok &= same_hex(out, 48, sha384_vectors[i].hex);
    }
    struct pnp_sha512 s;
    for (size_t step = 1; step <= 200 && ok; step += 13) {
        pnp_sha384_init(&s);
        for (size_t at = 0; at < 1000; at += step)
            pnp_sha512_update(&s, m + at, 1000 - at < step ? 1000 - at : step);
        pnp_sha384_final(&s, out);
        ok &= same_hex(out, 48, sha384_vectors[sizeof sha384_vectors / sizeof sha384_vectors[0] - 1].hex);
    }
    pnp_sha384(out, "abc", 3); /* FIPS 180-4's example (NIST's SHA_All examples) */
    ok &= same_hex(out, 48, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    check(ok, "SHA-384 matches hashlib and FIPS 180-4's example, whole and in pieces");
    ok = 1;
    for (size_t i = 0; i < sizeof key; i++)
        key[i] = (uint8_t)(i * 11 + 5);
    struct pnp_hmac384 h;
    for (size_t i = 0; i < sizeof hmac384_vectors / sizeof hmac384_vectors[0]; i++) {
        const struct hmac384v *v = &hmac384_vectors[i];
        pnp_hmac384_init(&h, key, v->keylen);
        pnp_hmac384_update(&h, m, v->len / 2); /* in two pieces */
        pnp_hmac384_update(&h, m + v->len / 2, v->len - v->len / 2);
        pnp_hmac384_final(&h, out);
        ok &= same_hex(out, 48, v->hex);
    }
    uint8_t k20[20]; /* RFC 4231 test case 1 */
    memset(k20, 0x0b, sizeof k20);
    pnp_hmac384_init(&h, k20, sizeof k20);
    pnp_hmac384_update(&h, "Hi There", 8);
    pnp_hmac384_final(&h, out);
    ok &= same_hex(out, 48, "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6");
    check(ok, "HMAC-SHA-384 matches Python's hmac (keys shorter than, equal to and longer than a block) and RFC 4231");
}

static void test_p384(void)
{
    uint8_t sk[48], pk[49], peer[49], ss[48], sig[96], want[96], m[1000], hedge[48];
    int ok = 1;
    msg(m, sizeof m);
    /* RFC 6979 appendix A.2.6 (P-384), SHA-384: pnp writes low s, so the RFC's s (both above n/2 here) as n - s */
    from_hex(sk, 48, "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5");
    ok &= pnp_p384_pub(pk, sk) == 0 && same_hex(pk, 49, "02ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b30"
                                                     "0c64def8f0ea9055866064a254515480bc13");
    ok &= pnp_p384_sign(sig, sk, "sample", 6, NULL) == 0 &&
          same_hex(sig, 96, "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46"
                            "6610b514ea0e87315e01bf24d9fcec70ecf18bf5e69dbad9a727ea302393848fb4f04c6cd0423fdc7169525094629eab");
    ok &= pnp_p384_verify(sig, pk, "sample", 6) == 0;
    ok &= pnp_p384_sign(sig, sk, "test", 4, NULL) == 0 &&
          same_hex(sig, 96, "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db"
                            "222f89fbb72bd275bc50ba507c9031b21741f94b7a1649e444e71e6edcfe09feeda66eae426701132db096e8860a83ce");
    check(ok, "ECDSA P-384 matches RFC 6979 appendix A.2.6 (SHA-384; low s) without additional data");
    int key_ok = 1, rej = 1, hedged = 1;
    for (size_t i = 0; i < sizeof p384_vectors / sizeof p384_vectors[0]; i++) {
        const struct p384v *v = &p384_vectors[i];
        from_hex(sk, 48, v->sk);
        from_hex(peer, 49, v->peer);
        key_ok &= pnp_p384_pub(pk, sk) == 0 && same_hex(pk, 49, v->pk) && pnp_p384_pk_ok(pk);
        key_ok &= pnp_p384_ecdh(ss, sk, peer) == 0 && same_hex(ss, 48, v->shared);
        key_ok &= pnp_p384_sign(sig, sk, m, v->mlen, NULL) == 0 && same_hex(sig, 96, v->sig);
        key_ok &= pnp_p384_verify(sig, pk, m, v->mlen) == 0;
        /* a changed r, s, message or key: refused */
        sig[5] ^= 1;
        rej &= pnp_p384_verify(sig, pk, m, v->mlen) < 0;
        sig[5] ^= 1, sig[60] ^= 1;
        rej &= pnp_p384_verify(sig, pk, m, v->mlen) < 0;
        sig[60] ^= 1;
        if (v->mlen) {
            m[0] ^= 1;
            rej &= pnp_p384_verify(sig, pk, m, v->mlen) < 0;
            m[0] ^= 1;
        }
        rej &= pnp_p384_verify(sig, peer, m, v->mlen) < 0;
        /* the same signature with s replaced by n - s: valid in the equation, refused (high s) */
        static const char N[] = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
        uint8_t n[48];
        from_hex(n, 48, N);
        memcpy(want, sig, 96);
        unsigned borrow = 0;
        for (int j = 47; j >= 0; j--) {
            unsigned d = (unsigned)n[j] - want[48 + j] - borrow;
            want[48 + j] = (uint8_t)d;
            borrow = (d >> 8) & 1;
        }
        rej &= pnp_p384_verify(want, pk, m, v->mlen) < 0;
        /* hedged: one hedge twice gives one signature; another hedge another r; all verify */
        memset(hedge, (int)i + 1, sizeof hedge);
        uint8_t s1[96], s2[96], s3[96];
        hedged &= pnp_p384_sign(s1, sk, m, v->mlen, hedge) == 0 && pnp_p384_sign(s2, sk, m, v->mlen, hedge) == 0;
        hedge[47] ^= 1;
        hedged &= pnp_p384_sign(s3, sk, m, v->mlen, hedge) == 0;
        hedged &= !memcmp(s1, s2, 96) && memcmp(s1, s3, 48) && memcmp(s1, sig, 48);
        hedged &= pnp_p384_verify(s1, pk, m, v->mlen) == 0 && pnp_p384_verify(s3, pk, m, v->mlen) == 0;
    }
    check(key_ok, "P-384 keys, ECDH and RFC 6979 signatures match the cryptography package's, and verify");
    check(rej, "ECDSA P-384 refuses a changed r, s, message or key, and the high-s twin of a valid signature");
    check(hedged, "ECDSA P-384 with additional data: one value gives one signature, another a different r; all verify");
    /* r and s each 0 or n: refused before any arithmetic */
    from_hex(sk, 48, p384_vectors[0].sk);
    pnp_p384_pub(pk, sk);
    pnp_p384_sign(sig, sk, m, 10, NULL);
    ok = 1;
    for (int part = 0; part < 2; part++) {
        memcpy(want, sig, 96);
        memset(want + 48 * part, 0, 48);
        ok &= pnp_p384_verify(want, pk, m, 10) < 0;
        from_hex(want + 48 * part, 48, "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
        ok &= pnp_p384_verify(want, pk, m, 10) < 0;
    }
    check(ok, "ECDSA P-384 refuses r or s equal to 0 or to n");
    /* points: the two with x = 0 are valid, as a key and as an ECDH peer */
    ok = 1;
    for (int i = 0; i < 2; i++) {
        from_hex(peer, 49, p384_x0[i]);
        ok &= pnp_p384_pk_ok(peer);
    }
    from_hex(sk, 48, p384_x0_sk);
    from_hex(peer, 49, p384_x0[0]);
    ok &= pnp_p384_ecdh(ss, sk, peer) == 0 && same_hex(ss, 48, p384_x0_shared);
    check(ok, "P-384 takes the valid points with x = 0, as a key and as an ECDH peer");
    static const char *const bad[] = {
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002", /* first byte 0 */
        "04000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002", /* 4 */
        "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002", /* 1 */
        "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", /* x = p */
        "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff000000000000000100000001", /* p + 2 */
        "02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", /* x = 1 */
        "03000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", /* (no y) */
    };
    ok = 1;
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        ok &= from_hex(peer, 49, bad[i]) == 49;
        ok &= !pnp_p384_pk_ok(peer) && pnp_p384_ecdh(ss, sk, peer) < 0 && pnp_p384_verify(sig, peer, m, 10) < 0;
    }
    from_hex(peer, 49, "02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002");
    ok &= pnp_p384_pk_ok(peer); /* x = 2 is on the curve: p + 2 above is its non-canonical twin */
    check(ok, "P-384 refuses a first byte other than 2 or 3, x >= p (x = p, and p + a valid x) and an x off the curve");
    /* private scalars: [1, n - 1] */
    memset(sk, 0, 48);
    ok = !pnp_p384_sk_ok(sk) && pnp_p384_pub(pk, sk) < 0;
    sk[47] = 1;
    ok &= pnp_p384_sk_ok(sk);
    from_hex(sk, 48, "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    ok &= !pnp_p384_sk_ok(sk);
    sk[47]--;
    ok &= pnp_p384_sk_ok(sk);
    check(ok, "P-384 private scalars: 0 and n refused, 1 and n - 1 taken");
}

static void test_mldsa(void)
{
    static uint8_t pk[PNP_MLDSA_PK], sig[PNP_MLDSA_SIG], sig2[PNP_MLDSA_SIG], m[1000], ctx[256];
    uint8_t xi[32], rnd[32] = {0}, h[32];
    int ok = 1, rej = 1;
    msg(m, sizeof m);
    for (size_t i = 0; i < sizeof ctx; i++)
        ctx[i] = (uint8_t)(i * 3 + 1);
    for (size_t i = 0; i < sizeof mldsa_vectors / sizeof mldsa_vectors[0]; i++) {
        const struct mldsav *v = &mldsa_vectors[i];
        from_hex(xi, 32, v->xi);
        pnp_mldsa_pub(pk, xi);
        pnp_sha3_256(h, pk, sizeof pk);
        ok &= same_hex(h, 32, v->pk_sha3);
        ok &= pnp_mldsa_sign(sig, xi, ctx, v->ctxlen, m, v->mlen, rnd) == 0;
        pnp_sha3_256(h, sig, sizeof sig);
        ok &= same_hex(h, 32, v->sig_sha3);
        ok &= pnp_mldsa_verify(sig, pk, ctx, v->ctxlen, m, v->mlen) == 0;
        /* changed c~, z, the hints, the message, the context, or the key: refused */
        static const size_t at[] = {3, 64 + 1000, PNP_MLDSA_SIG - 80};
        for (size_t j = 0; j < 3; j++) {
            sig[at[j]] ^= 1;
            rej &= pnp_mldsa_verify(sig, pk, ctx, v->ctxlen, m, v->mlen) < 0;
            sig[at[j]] ^= 1;
        }
        m[1] ^= 1;
        rej &= pnp_mldsa_verify(sig, pk, ctx, v->ctxlen, m, v->mlen) < 0;
        m[1] ^= 1;
        rej &= pnp_mldsa_verify(sig, pk, ctx, v->ctxlen + 1, m, v->mlen) < 0;
        pk[40] ^= 1;
        rej &= pnp_mldsa_verify(sig, pk, ctx, v->ctxlen, m, v->mlen) < 0;
        pk[40] ^= 1;
    }
    check(ok, "ML-DSA-87 public keys and deterministic signatures (with contexts) match OpenSSL's, and verify");
    /* the hint encoding (HintBitUnpack, Algorithm 21): a count above omega, counts going down, unsorted indexes */
    from_hex(xi, 32, mldsa_vectors[0].xi);
    pnp_mldsa_pub(pk, xi);
    pnp_mldsa_sign(sig, xi, ctx, 0, m, 2, rnd);
    uint8_t *hint = sig + PNP_MLDSA_SIG - 75 - 8; /* omega index bytes, then a running count per row */
    memcpy(sig2, sig, sizeof sig);
    sig2[PNP_MLDSA_SIG - 1] = 76;
    rej &= pnp_mldsa_verify(sig2, pk, ctx, 0, m, 2) < 0;
    memcpy(sig2, sig, sizeof sig);
    uint8_t *h2 = sig2 + (hint - sig);
    if (h2[75 + 7] >= 2) { /* two indexes in a row's range swapped: not increasing */
        int r = 0;
        while (h2[75 + r] < 2)
            r++;
        size_t lo = r ? h2[75 + r - 1] : 0;
        if (h2[75 + r] - lo >= 2) {
            uint8_t t = h2[lo];
            h2[lo] = h2[lo + 1];
            h2[lo + 1] = t;
            rej &= pnp_mldsa_verify(sig2, pk, ctx, 0, m, 2) < 0;
        }
    }
    memcpy(sig2, sig, sizeof sig);
    if (sig2[PNP_MLDSA_SIG - 1] < 75) { /* a non-zero byte after the last index */
        sig2[PNP_MLDSA_SIG - 8 - 75 + 74] = 1;
        rej &= pnp_mldsa_verify(sig2, pk, ctx, 0, m, 2) < 0;
    }
    check(rej, "ML-DSA-87 refuses a changed c~, z, hint, message, context or key, and malformed hint encodings");
    /* OpenSSL's hedged signature verifies; pnp's hedged signatures differ with rnd and verify */
    from_hex(xi, 32, mldsa_hedged_xi);
    pnp_mldsa_pub(pk, xi);
    memcpy(sig, mldsa_hedged_sig, sizeof sig);
    size_t cl = strlen(mldsa_hedged_ctx);
    ok = pnp_mldsa_verify(sig, pk, (const uint8_t *)mldsa_hedged_ctx, cl, m, mldsa_hedged_mlen) == 0;
    memset(rnd, 0x5a, sizeof rnd);
    ok &= pnp_mldsa_sign(sig, xi, ctx, 7, m, 50, rnd) == 0;
    rnd[0] ^= 1;
    ok &= pnp_mldsa_sign(sig2, xi, ctx, 7, m, 50, rnd) == 0 && memcmp(sig, sig2, sizeof sig);
    ok &= pnp_mldsa_verify(sig, pk, ctx, 7, m, 50) == 0 && pnp_mldsa_verify(sig2, pk, ctx, 7, m, 50) == 0;
    ok &= pnp_mldsa_sign(sig, xi, ctx, 256, m, 50, rnd) < 0; /* a context of 256 bytes: refused */
    check(ok, "ML-DSA-87 verifies OpenSSL's hedged signature; pnp's hedged signatures differ by rnd and verify");
}

static void test_sntrup(void)
{
    const struct pnp_sntrup *P = &PNP_SNTRUP761;
    static uint8_t rb[65536], pk[PNP_SNTRUP1277_PK], sk[PNP_SNTRUP1277_SK], ct[PNP_SNTRUP1277_CT];
    uint8_t ss[32], ss2[32], h[32];
    int sizes = PNP_SNTRUP_SK(P) == 1763 && PNP_SNTRUP_CT(P) == 1039 && P->pk == 1158;
    int keys_ok = 1, ct_ok = 1, dec_ok = 1, rej_ok = 1;
    for (size_t i = 0; i < sizeof sntrup761_vectors / sizeof sntrup761_vectors[0]; i++) {
        const struct sntrupv *v = &sntrup761_vectors[i];
        uint8_t sb[2] = {'s', (uint8_t)v->seed}; /* the generator's stream (tests/oqs_vectors.c sntrup_case) */
        pnp_shake256(rb, sizeof rb, sb, 2);
        for (size_t j = 0; v->zero_g && j < 4 * 761; j++)
            rb[j] = j % 4 == 3 ? 0x20 : 0;
        struct fixed_rnd fr = {rb, v->keygen_len, 0};
        pnp_sntrup_keypair(P, pk, sk, fixed_rnd, &fr);
        keys_ok &= !fr.overrun && fr.left == 0; /* every byte liboqs read, a thrown-away g's included, and no more */
        pnp_sha3_256(h, pk, P->pk);
        keys_ok &= same_hex(h, 32, v->pk_sha3);
        pnp_sha3_256(h, sk, PNP_SNTRUP_SK(P));
        keys_ok &= same_hex(h, 32, v->sk_sha3);
        fr = (struct fixed_rnd){rb + v->keygen_len, v->encaps_len, 0};
        pnp_sntrup_enc(P, ct, ss, pk, fixed_rnd, &fr);
        ct_ok &= !fr.overrun && fr.left == 0;
        pnp_sha3_256(h, ct, PNP_SNTRUP_CT(P));
        ct_ok &= same_hex(h, 32, v->ct_sha3) && same_hex(ss, 32, v->ss);
        pnp_sntrup_dec(P, ss2, ct, sk);
        dec_ok &= !memcmp(ss, ss2, 32) && pnp_sntrup_pk_ok(P, pk);
        ct[100] ^= 0x04;
        pnp_sntrup_dec(P, ss2, ct, sk);
        ct[100] ^= 0x04;
        rej_ok &= same_hex(ss2, 32, v->ss_reject) && memcmp(ss, ss2, 32);
    }
    check(keys_ok && sizes, "sntrup761 key pairs match liboqs's from the same bytes, a redrawn g included");
    check(ct_ok, "sntrup761 ciphertexts and session keys match liboqs's");
    check(dec_ok, "sntrup761 decapsulation gives the session key back");
    check(rej_ok, "sntrup761 rejects a changed ciphertext implicitly (liboqs's rejection key)");
    /* sntrup1277: the sizes, a round trip, f's weight, implicit rejection as Hash_0(Hash_3(rho), C) */
    P = &PNP_SNTRUP1277;
    sizes = P->pk == 2067 && P->rounded == 1815 && PNP_SNTRUP_SK(P) == 3059 && PNP_SNTRUP_CT(P) == 1847 &&
            PNP_SNTRUP_SMALL(P) == 320;
    check(sizes, "sntrup1277 sizes: public key 2,067, private key 3,059, ciphertext 1,815 + 32");
    for (size_t i = 0; i < sizeof rb; i++)
        rb[i] = (uint8_t)(i * 13 + 5 + (i >> 8));
    struct fixed_rnd fr = {rb, sizeof rb, 0};
    pnp_sntrup_keypair(P, pk, sk, fixed_rnd, &fr);
    int ok = !fr.overrun && sizeof rb - fr.left == 2 * 4 * 1277 + 320 && pnp_sntrup_pk_ok(P, pk);
    int weight = 0; /* f = sk's first 320 bytes, four coefficients a byte (value + 1), the last byte one */
    for (int c = 0; c < 1277; c++)
        weight += ((sk[c / 4] >> (2 * (c % 4))) & 3) != 1;
    ok &= weight == 492 && !memcmp(sk + 640, pk, 2067);
    uint8_t cache[64], pre[1 + 2067];
    pre[0] = 4;
    memcpy(pre + 1, pk, 2067);
    pnp_sha512(cache, pre, sizeof pre);
    ok &= !memcmp(sk + 3027, cache, 32); /* the cached Hash_4(pk) */
    fr = (struct fixed_rnd){rb + 1000, 4 * 1277, 0};
    pnp_sntrup_enc(P, ct, ss, pk, fixed_rnd, &fr);
    ok &= !fr.overrun && fr.left == 0;
    pnp_sntrup_dec(P, ss2, ct, sk);
    ok &= !memcmp(ss, ss2, 32);
    check(ok, "sntrup1277: key generation reads 2 x 4p + 320 bytes, f has weight 492, the session key round-trips");
    ct[500] ^= 0x10;
    pnp_sntrup_dec(P, ss2, ct, sk);
    /* Hash_0(Hash_3(rho) || C), Hash_b(x) = SHA-512(b || x)[0..32), written out here from the specification */
    static uint8_t in[1 + 32 + 1847];
    uint8_t r3[1 + 320], d[64];
    r3[0] = 3;
    memcpy(r3 + 1, sk + 640 + 2067, 320);
    pnp_sha512(d, r3, sizeof r3);
    in[0] = 0;
    memcpy(in + 1, d, 32);
    memcpy(in + 33, ct, 1847);
    pnp_sha512(d, in, sizeof in);
    ok = !memcmp(ss2, d, 32) && memcmp(ss2, ss, 32);
    uint8_t ss3[32];
    pnp_sntrup_dec(P, ss3, ct, sk);
    ok &= !memcmp(ss2, ss3, 32);
    check(ok, "sntrup1277 rejects a changed ciphertext implicitly, with Hash_0(Hash_3(rho), C)");
    /* a public key that decodes but doesn't encode back to itself (values reduced mod q on the way in) */
    memset(pk + 2067 - 3, 0xff, 3);
    check(!pnp_sntrup_pk_ok(P, pk), "sntrup1277 refuses a public key with a non-canonical encoding");
}

/* What signing and decapsulation leave on the stack below the caller: a stretch of DEEP bytes, copied after three
 * runs (key 1, key 1 again, key 2) of one deterministic operation. A byte the same after both key-1 runs and different
 * after key 2's is a leftover that depends on the key. Not under AddressSanitizer, which keeps its own bookkeeping on
 * the stack. */
#define DEEP (192 << 10)
typedef void (*secret_op)(int key);
static __attribute__((noinline)) void op_snap(uint8_t *snap, secret_op op, int key)
{
    op(key);
    volatile uint8_t *top = (volatile uint8_t *)__builtin_frame_address(0) - 512 - DEEP;
    for (size_t i = 0; i < DEEP; i++)
        snap[i] = top[i];
}

static void op_p384(int key)
{
    uint8_t sk[48], sig[96];
    memset(sk, 0x11 * key, sizeof sk);
    pnp_p384_sign(sig, sk, "stack", 5, NULL);
}

static void op_mldsa(int key)
{
    static uint8_t sig[PNP_MLDSA_SIG];
    uint8_t xi[32], rnd[32] = {0};
    memset(xi, 0x11 * key, sizeof xi);
    pnp_mldsa_sign(sig, xi, NULL, 0, "stack", 5, rnd);
}

static void op_sntrup(int key)
{
    static uint8_t pk[PNP_SNTRUP1277_PK], sk[2][PNP_SNTRUP1277_SK], ct[PNP_SNTRUP1277_CT], rb[12000];
    static int made;
    uint8_t ss[32];
    if (!made) { /* two key pairs, one ciphertext to the first: made once, before any snapshot */
        for (int k = 0; k < 2; k++) {
            memset(rb, 0x31 + k, sizeof rb);
            for (size_t i = 0; i < sizeof rb; i++)
                rb[i] = (uint8_t)(rb[i] + i * 7 + (i >> 9));
            struct fixed_rnd fr = {rb, sizeof rb, 0};
            pnp_sntrup_keypair(&PNP_SNTRUP1277, pk, sk[k], fixed_rnd, &fr);
            if (k == 0) {
                fr = (struct fixed_rnd){rb, sizeof rb, 0};
                pnp_sntrup_enc(&PNP_SNTRUP1277, ct, ss, pk, fixed_rnd, &fr);
            }
        }
        made = 1;
    }
    pnp_sntrup_dec(&PNP_SNTRUP1277, ss, ct, sk[key - 1]);
}

static void test_stack(void)
{
#if defined(__SANITIZE_ADDRESS__)
    printf("SKIP the stack checks (AddressSanitizer)\n");
#else
    static const struct {
        secret_op op;
        const char *name;
    } ops[] = {{op_p384, "ECDSA P-384 signing"}, {op_mldsa, "ML-DSA-87 signing"}, {op_sntrup, "sntrup1277 decapsulation"}};
    uint8_t *a = malloc(DEEP), *b = malloc(DEEP), *c = malloc(DEEP);
    if (!a || !b || !c)
        exit(1);
    for (size_t o = 0; o < sizeof ops / sizeof ops[0]; o++) {
        ops[o].op(1); /* the first run makes the sntrup keys */
        op_snap(a, ops[o].op, 1);
        op_snap(b, ops[o].op, 1);
        op_snap(c, ops[o].op, 2);
        size_t n = 0, touched = 0;
        for (size_t i = 0; i < DEEP; i++)
            n += a[i] == b[i] && a[i] != c[i], touched += a[i] != 0;
        char what[120];
        printf("%s: %zu key-dependent bytes left on the stack (%zu non-zero bytes looked at)\n", ops[o].name, n,
               touched);
        snprintf(what, sizeof what, "%s leaves no byte on the stack that depends on the key", ops[o].name);
        check(n == 0, what);
    }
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

static void pat(uint8_t *b, size_t n, unsigned a, unsigned c)
{
    for (size_t i = 0; i < n; i++)
        b[i] = (uint8_t)(i * a + c);
}

/* Remote v3's fingerprint (SHAKE256 || SHA-512 halves), digests and composite signatures (remote.c): the first two
 * against hashlib (tests/remote_vectors.py), the signatures against ones built here by hand from docs/remote-format.md
 * ("Composite signatures"), so remote.c's own assembly of the three parts' inputs isn't what's tested against. */
#define PROF "PNP composite v3 (ECDSA-P384 + ML-DSA-87 + SLH-DSA-SHAKE-256s)"
static const char *const PART[3] = {PROF ": ECDSA-P384", PROF ": ML-DSA-87", PROF ": SLH-DSA-SHAKE-256s"};

/* part i's message: LEN8(label) || label || LEN8(ctx) || ctx || F || d */
static size_t part_in(uint8_t *x, const char *label, const char *ctx, const uint8_t fp[RM_FP_LEN], const uint8_t *d,
                      size_t dl)
{
    size_t n = 0, ll = strlen(label), cl = strlen(ctx);
    x[n++] = (uint8_t)ll;
    memcpy(x + n, label, ll), n += ll;
    x[n++] = (uint8_t)cl;
    memcpy(x + n, ctx, cl), n += cl;
    memcpy(x + n, fp, RM_FP_LEN), n += RM_FP_LEN;
    memcpy(x + n, d, dl);
    return n + dl;
}

static void test_composite(void)
{
    int ok = 1;
    for (size_t i = 0; i < sizeof fp_vectors / sizeof fp_vectors[0]; i++) {
        uint8_t b[RM_PUB_LEN], fp[RM_FP_LEN];
        struct rm_pub k;
        pat(b, sizeof b, fp_vectors[i].a, fp_vectors[i].b);
        memcpy(k.slh, b, PNP_SLH_PK), memcpy(k.ec, b + PNP_SLH_PK, PNP_P384_PK);
        memcpy(k.ml, b + PNP_SLH_PK + PNP_P384_PK, PNP_MLDSA_PK);
        rm_fingerprint(&k, fp);
        ok &= same_hex(fp, RM_FP_LEN, fp_vectors[i].fp);
    }
    check(ok, "v3 fingerprint = SHAKE256(I, 32) || SHA-512(I)[0..32], I = label || SLH-DSA, P-384, ML-DSA keys, as "
              "hashlib computes it");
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

    /* an identity made by hand, and a second one differing in one byte of its ML-DSA key (so in its fingerprint) */
    static const char ctx[] = "PNP Remote signature v3", other_ctx[] = "PNP Remote package v3";
    const size_t cl = sizeof ctx - 1;
    uint8_t seeds[3 * PNP_SLH_N], slh_sk[PNP_SLH_SK], ec_sk[PNP_P384_SK], xi[PNP_MLDSA_SEED], m[100], d[RM_DG];
    uint8_t fp[RM_FP_LEN], fpo[RM_FP_LEN], rnd[PNP_MLDSA_RND] = {0}, hedge[PNP_P384_HEDGE];
    static uint8_t sig[RM_CSIG], s2[RM_CSIG], x[1024];
    struct rm_pub k, other;
    pat(seeds, sizeof seeds, 13, 1), pat(ec_sk, sizeof ec_sk, 7, 1), pat(xi, sizeof xi, 29, 5);
    pnp_slh_keygen(k.slh, slh_sk, seeds);
    pnp_p384_pub(k.ec, ec_sk);
    pnp_mldsa_pub(k.ml, xi);
    other = k;
    other.ml[0] ^= 1;
    rm_fingerprint(&k, fp);
    rm_fingerprint(&other, fpo);
    msg(m, sizeof m);
    rm_dg(d, m, sizeof m);
    /* the three parts: ECDSA and ML-DSA over the whole of D, SLH-DSA over its SHA3-512 half; ML-DSA and SLH-DSA also
     * take ctx as their own (FIPS 204 / 205) context */
    ok = pnp_p384_sign(sig, ec_sk, x, part_in(x, PART[0], ctx, fp, d, RM_DG), NULL) == 0;
    ok &= pnp_mldsa_sign(sig + PNP_P384_SIG, xi, (const uint8_t *)ctx, cl, x, part_in(x, PART[1], ctx, fp, d, RM_DG),
                         rnd) == 0;
    ok &= pnp_slh_sign(sig + PNP_P384_SIG + PNP_MLDSA_SIG, x, part_in(x, PART[2], ctx, fp, d, 64),
                       (const uint8_t *)ctx, cl, slh_sk, NULL) == 0;
    ok &= rm_cverify(sig, ctx, d, &k) == 1;
    check(ok, "a composite signature built by hand from its description verifies");

    ok = 1;
    static const size_t at[3] = {10, PNP_P384_SIG + 10, PNP_P384_SIG + PNP_MLDSA_SIG + 10};
    for (int p = 0; p < 3; p++) {
        sig[at[p]] ^= 1;
        ok &= rm_cverify(sig, ctx, d, &k) == 0;
        sig[at[p]] ^= 1;
    }
    d[100] ^= 1; /* the SHA-512 half of D alone: SLH-DSA (SHA3-512 half) still verifies, the other two don't */
    ok &= rm_cverify(sig, ctx, d, &k) == 0;
    d[100] ^= 1;
    ok &= rm_cverify(sig, other_ctx, d, &k) == 0 && rm_cverify(sig, ctx, d, &other) == 0;
    check(ok, "each of the three parts changed in turn is refused, and so are a changed SHA-512 digest, another "
              "context and another identity's keys");

    /* one part made again over a wrong input, the other two left good: each must be refused. The same part made
     * again over the right input (fresh hedge or rnd) verifies, so the refusals come from the input. */
    struct {
        int part, label, plain;
        const char *xctx, *fctx;
        const uint8_t *f;
        const char *what;
    } bad[] = {
        {0, 1, 0, ctx, ctx, fp, "ECDSA with ML-DSA's label"},
        {0, 0, 0, ctx, ctx, fpo, "ECDSA with another identity's fingerprint"},
        {0, 0, 0, other_ctx, ctx, fp, "ECDSA with another context"},
        {0, 0, 1, ctx, ctx, fp, "plain ECDSA over D"},
        {1, 0, 0, ctx, ctx, fp, "ML-DSA with ECDSA's label"},
        {1, 1, 0, ctx, ctx, fpo, "ML-DSA with another identity's fingerprint"},
        {1, 1, 0, other_ctx, ctx, fp, "ML-DSA with another context in its message"},
        {1, 1, 0, ctx, other_ctx, fp, "ML-DSA with another FIPS 204 context"},
        {1, 1, 1, ctx, "", fp, "plain ML-DSA over D"},
        {2, 1, 0, ctx, ctx, fp, "SLH-DSA with ML-DSA's label"},
    };
    ok = 1;
    int good = 1;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        size_t xl = bad[i].plain ? (memcpy(x, d, RM_DG), RM_DG)
                                 : part_in(x, PART[bad[i].label], bad[i].xctx, bad[i].f, d, bad[i].part == 2 ? 64 : RM_DG);
        const uint8_t *fc = (const uint8_t *)bad[i].fctx;
        size_t fl = strlen(bad[i].fctx);
        memcpy(s2, sig, RM_CSIG);
        if (bad[i].part == 0)
            pnp_p384_sign(s2, ec_sk, x, xl, NULL);
        else if (bad[i].part == 1)
            pnp_mldsa_sign(s2 + PNP_P384_SIG, xi, fc, fl, x, xl, rnd);
        else
            pnp_slh_sign(s2 + PNP_P384_SIG + PNP_MLDSA_SIG, x, xl, fc, fl, slh_sk, NULL);
        int r = rm_cverify(s2, ctx, d, &k);
        if (r)
            printf("  accepted: %s\n", bad[i].what);
        ok &= r == 0;
    }
    pat(hedge, sizeof hedge, 3, 3), pat(rnd, sizeof rnd, 5, 5);
    memcpy(s2, sig, RM_CSIG);
    pnp_p384_sign(s2, ec_sk, x, part_in(x, PART[0], ctx, fp, d, RM_DG), hedge);
    good &= memcmp(s2, sig, PNP_P384_SIG) != 0 && rm_cverify(s2, ctx, d, &k) == 1;
    pnp_mldsa_sign(s2 + PNP_P384_SIG, xi, (const uint8_t *)ctx, cl, x, part_in(x, PART[1], ctx, fp, d, RM_DG), rnd);
    good &= memcmp(s2 + PNP_P384_SIG, sig + PNP_P384_SIG, PNP_MLDSA_SIG) != 0 && rm_cverify(s2, ctx, d, &k) == 1;
    check(good, "parts made again over the right input with fresh hedging verify");
    check(ok, "a part over another part's label, another fingerprint, another context, or plain D is refused");
    explicit_bzero(slh_sk, sizeof slh_sk);
}

/* Remote's two layers (rlayer.c, rlayer_outer.c): both combiners, the outer keystream and keyed BLAKE2b, against
 * hashlib working from their descriptions (tests/remote_vectors.py). A combiner that dropped or mis-sized an input
 * would still decrypt its own packages; these catch it. */
_Static_assert(RV_HDR == RM_PKG_HDR, "tests/remote_vectors.py's clear header is the size pnp's is");
static void test_layers(void)
{
    static uint8_t hdr[RM_PKG_HDR], bind[RL_BIND_LEN];
    uint8_t ss[6][48], k[RL_IKEYS]; /* inner FrodoKEM, ML-KEM, HQC; outer McEliece, sntrup1277, P-384 */
    msg(hdr, sizeof hdr);
    pat(bind, sizeof bind, 11, 5);
    static const unsigned ab[2][6][2] = {{{1, 0}, {1, 32}, {41, 7}, {3, 1}, {5, 9}, {13, 2}},
                                         {{17, 4}, {19, 6}, {43, 9}, {23, 8}, {29, 10}, {31, 12}}};
    int ok_i = 1, ok_o = 1;
    for (int c = 0; c < 2; c++) {
        for (int j = 0; j < 6; j++)
            pat(ss[j], 48, ab[c][j][0], ab[c][j][1]);
        ok_i &= rl_combine_inner(k, ss[0], ss[1], ss[2], hdr, bind) == 0 &&
                same_hex(k, RL_IKEYS, layer_vectors[c].inner);
        rl_combine_outer(k, ss[3], ss[4], ss[5], hdr, bind);
        ok_o &= same_hex(k, RL_OKEYS, layer_vectors[c].outer);
    }
    check(ok_i, "inner combiner: SHAKE256(\"PNP Remote v3 inner\" || FrodoKEM || ML-KEM || HQC || header || their pkh), "
                "the MAC keys' top bits cleared, as hashlib computes it");
    check(ok_o, "outer combiner: keyed BLAKE2b keys from BLAKE2b-512(\"PNP Remote v3 outer\" || McEliece || sntrup1277 || "
                "P-384 (48) || header || McEliece's pkh || sntrup1277 key || P-384 key), as hashlib computes it");
    /* the combiners use every input: one bit of any changes the keys */
    uint8_t k0[RL_IKEYS], k1[RL_IKEYS];
    int ok = 1;
    for (int j = 0; j < 6; j++)
        pat(ss[j], 48, ab[0][j][0], ab[0][j][1]);
    rl_combine_inner(k0, ss[0], ss[1], ss[2], hdr, bind);
    uint8_t *const iflip[] = {ss[0] + 31, ss[1], ss[2] + 31, hdr + RM_PKG_HDR - 1, bind + 32, bind + 95, bind + RM_PKH - 1};
    for (size_t which = 0; which < sizeof iflip / sizeof iflip[0]; which++) {
        *iflip[which] ^= 1;
        rl_combine_inner(k1, ss[0], ss[1], ss[2], hdr, bind);
        ok &= memcmp(k0, k1, RL_IKEYS) != 0;
        *iflip[which] ^= 1;
    }
    rl_combine_outer(k0, ss[3], ss[4], ss[5], hdr, bind);
    uint8_t *const flip[] = {ss[3] + 31, ss[4] + 31, ss[5] + 47, hdr, bind + 31, bind + RM_PKH + PNP_SNTRUP1277_PK - 1,
                             bind + RL_BIND_LEN - 1};
    for (size_t which = 0; which < sizeof flip / sizeof flip[0]; which++) {
        *flip[which] ^= 1;
        rl_combine_outer(k1, ss[3], ss[4], ss[5], hdr, bind);
        ok &= memcmp(k0, k1, RL_OKEYS) != 0;
        *flip[which] ^= 1;
    }
    check(ok, "each combiner's key changes with one bit of any of its inputs (every secret, P-384's 48th byte too, the "
              "header, pkh, the sntrup1277 and P-384 keys)");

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
    test_sha384();
    test_p384();
    test_mldsa();
    test_sntrup();
    test_stack();
    test_words();
    test_composite();
    test_layers();
    test_mceliece();
    test_mlkem();
    test_hqc();
    test_frodo();
    test_keccak();
    test_slhdsa();
    return fails;
}
