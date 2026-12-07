/* Writes tests/oqs_vectors.h: expected values for PNP Remote's KEMs from liboqs (an implementation independent of
 * pnp's C code). Run by hand, never by make or CI (liboqs isn't a dependency of pnp or its tests):
 *
 *   git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git && cd liboqs
 *   cmake -S . -B build -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON -DOQS_MINIMAL_BUILD="KEM_frodokem_1344_shake;KEM_classic_mceliece_8192128;KEM_ml_kem_1024;KEM_ntruprime_sntrup761" \
 *         -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
 *   cc -O2 -I build/include -I src/common/sha3 PNP/tests/oqs_vectors.c build/lib/liboqs.a \
 *      build/lib/liboqs-internal.a -o oqs_vectors && ./oqs_vectors > PNP/tests/oqs_vectors.h
 * (PNP: this repository. SHA3 comes from liboqs's internal library, as the public one no longer exports it.
 * tests/xcheck/liboqs.sh builds the same liboqs into .oqs: -I .oqs/build/include -I .oqs/src/src/common/sha3.)
 *
 * liboqs draws its randomness through OQS_randombytes; a custom source hands it fixed bytes, which go into the
 * header too, so pnp's functions can be called with the same bytes. Each case records: the key generation and
 * encapsulation bytes, SHA3-256 of the public key, private key and ciphertext (they're tens of KB), the shared
 * secret, and the secret decapsulation gives for the ciphertext with one bit flipped (implicit rejection). */
#include <oqs/oqs.h>
#include "sha3.h" /* liboqs-internal: src/common/sha3 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t stream[65536];
static size_t stream_pos, stream_used;

static void fixed_bytes(uint8_t *out, size_t n)
{
    if (stream_pos + n > sizeof stream) {
        fprintf(stderr, "stream exhausted\n");
        exit(1);
    }
    memcpy(out, stream + stream_pos, n);
    stream_pos += n;
}

static void hex(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
}

static void sha3hex(const uint8_t *b, size_t n)
{
    uint8_t h[32];
    OQS_SHA3_sha3_256(h, b, n);
    hex(h, 32);
}

/* one case: stream byte i = (i * 13 + seed * 101 + 7) mod 256 */
static void kem_case(const char *alg, unsigned seed)
{
    OQS_KEM *k = OQS_KEM_new(alg);
    if (!k) {
        fprintf(stderr, "%s not built\n", alg);
        exit(1);
    }
    uint8_t *pk = malloc(k->length_public_key), *sk = malloc(k->length_secret_key);
    uint8_t *ct = malloc(k->length_ciphertext), ss[64], ss2[64], ssr[64];
    for (size_t i = 0; i < sizeof stream; i++)
        stream[i] = (uint8_t)(i * 13 + seed * 101 + 7);
    stream_pos = 0;
    if (OQS_KEM_keypair(k, pk, sk) != OQS_SUCCESS)
        exit(1);
    size_t kg = stream_pos;
    if (OQS_KEM_encaps(k, ct, ss, pk) != OQS_SUCCESS)
        exit(1);
    size_t en = stream_pos - kg;
    stream_used = stream_pos;
    if (OQS_KEM_decaps(k, ss2, ct, sk) != OQS_SUCCESS || memcmp(ss, ss2, k->length_shared_secret))
        exit(1);
    ct[100] ^= 0x04;
    OQS_KEM_decaps(k, ssr, ct, sk);
    ct[100] ^= 0x04;
    printf("    {%u, \"", seed);
    hex(stream, kg);
    printf("\",\n     \"");
    hex(stream + kg, en);
    printf("\",\n     \"");
    sha3hex(pk, k->length_public_key);
    printf("\", \"");
    sha3hex(sk, k->length_secret_key);
    printf("\",\n     \"");
    sha3hex(ct, k->length_ciphertext);
    printf("\", \"");
    hex(ss, k->length_shared_secret);
    printf("\",\n     \"");
    hex(ssr, k->length_shared_secret);
    printf("\"},\n");
    free(pk);
    free(sk);
    free(ct);
    OQS_KEM_free(k);
}

/* Classic McEliece: pnp's private key has its own layout (the support instead of control bits), so the parts the
 * two share are recorded: delta, c and g (the first 40 + 2t bytes) and s (the last n/8). Encapsulation may draw
 * several 256-byte blocks (a draw with a repeated position is redrawn); all of them are recorded. */
static void mce_case(unsigned seed)
{
    OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_classic_mceliece_8192128);
    if (!k) {
        fprintf(stderr, "Classic McEliece 8192128 not built\n");
        exit(1);
    }
    uint8_t *pk = malloc(k->length_public_key), *sk = malloc(k->length_secret_key);
    uint8_t *ct = malloc(k->length_ciphertext), ss[32], ss2[32], ssr[32];
    /* SHAKE256 of the seed number: a pattern like kem_case's almost never repeats a 13-bit position, and the
     * redraw path should be exercised */
    uint8_t sb = (uint8_t)seed;
    OQS_SHA3_shake256(stream, sizeof stream, &sb, 1);
    stream_pos = 0;
    if (OQS_KEM_keypair(k, pk, sk) != OQS_SUCCESS) {
        fprintf(stderr, "McEliece keypair failed\n");
        exit(1);
    }
    size_t kg = stream_pos;
    if (OQS_KEM_encaps(k, ct, ss, pk) != OQS_SUCCESS) {
        fprintf(stderr, "McEliece encaps failed\n");
        exit(1);
    }
    size_t en = stream_pos - kg;
    if (OQS_KEM_decaps(k, ss2, ct, sk) != OQS_SUCCESS || memcmp(ss, ss2, 32)) {
        fprintf(stderr, "McEliece decaps failed\n");
        exit(1);
    }
    ct[100] ^= 0x04;
    OQS_KEM_decaps(k, ssr, ct, sk);
    ct[100] ^= 0x04;
    printf("    {%u, \"", seed);
    hex(stream, kg);
    printf("\",\n     \"");
    hex(stream + kg, en);
    printf("\",\n     \"");
    sha3hex(pk, k->length_public_key);
    printf("\",\n     \"");
    hex(sk, 40 + 256);
    printf("\",\n     \"");
    sha3hex(sk + k->length_secret_key - 1024, 1024);
    printf("\",\n     \"");
    hex(ct, k->length_ciphertext);
    printf("\", \"");
    hex(ss, 32);
    printf("\", \"");
    hex(ssr, 32);
    printf("\"},\n");
    free(pk);
    free(sk);
    free(ct);
    OQS_KEM_free(k);
}

/* sntrup761 (sntrup1277 isn't in liboqs; pnp's sntrup.c runs both from one parametrised code): the stream is SHAKE256
 * of the seed number, as for McEliece. A random g is practically always invertible mod 3 (x^p - x - 1 has no small
 * factors mod 3), so with zero_g the stream starts with 4p bytes that make g = 0 instead (each word 0x20000000:
 * ((0x20000000 x 3) >> 30) - 1 = 0): key generation must throw that g away and read the next 4p bytes, so key generation
 * reads 4p bytes more. The stream is recorded as its seed and the byte counts each step read (a test regenerates it
 * with pnp's SHAKE256, checked on its own against hashlib); the bytes themselves would run past C's string limits. */
static void sntrup_case(unsigned seed, int zero_g)
{
    OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ntruprime_sntrup761);
    if (!k) {
        fprintf(stderr, "sntrup761 not built\n");
        exit(1);
    }
    uint8_t pk[1158], sk[1763], ct[1039], ss[32], ss2[32], ssr[32];
    uint8_t sb[2] = {'s', (uint8_t)seed};
    OQS_SHA3_shake256(stream, sizeof stream, sb, 2);
    for (size_t i = 0; zero_g && i < 4 * 761; i++)
        stream[i] = i % 4 == 3 ? 0x20 : 0;
    stream_pos = 0;
    if (k->length_public_key != sizeof pk || k->length_secret_key != sizeof sk || k->length_ciphertext != sizeof ct ||
        OQS_KEM_keypair(k, pk, sk) != OQS_SUCCESS) {
        fprintf(stderr, "sntrup761 keypair failed\n");
        exit(1);
    }
    size_t kg = stream_pos;
    if (OQS_KEM_encaps(k, ct, ss, pk) != OQS_SUCCESS || OQS_KEM_decaps(k, ss2, ct, sk) != OQS_SUCCESS ||
        memcmp(ss, ss2, 32)) {
        fprintf(stderr, "sntrup761 encaps/decaps failed\n");
        exit(1);
    }
    size_t en = stream_pos - kg;
    ct[100] ^= 0x04;
    OQS_KEM_decaps(k, ssr, ct, sk);
    ct[100] ^= 0x04;
    OQS_KEM_free(k);
    printf("    {%u, %d, %zu, %zu,\n     \"", seed, zero_g, kg, en);
    sha3hex(pk, sizeof pk);
    printf("\", \"");
    sha3hex(sk, sizeof sk);
    printf("\",\n     \"");
    sha3hex(ct, sizeof ct);
    printf("\", \"");
    hex(ss, 32);
    printf("\",\n     \"");
    hex(ssr, 32);
    printf("\"},\n");
}

int main(void)
{
    OQS_randombytes_custom_algorithm(fixed_bytes);
    printf("/* Generated by tests/oqs_vectors.c (liboqs %s). Don't edit by hand. */\n", OQS_version());
    printf("struct kemv { unsigned seed; const char *keygen_rnd, *encaps_rnd, *pk_sha3, *sk_sha3, *ct_sha3, *ss, "
           "*ss_reject; };\n");
    printf("static const struct kemv frodo_vectors[] = {\n");
    for (unsigned s = 1; s <= 3; s++)
        kem_case(OQS_KEM_alg_frodokem_1344_shake, s);
    printf("};\n");
    printf("static const struct kemv mlkem_vectors[] = {\n");
    for (unsigned s = 1; s <= 3; s++)
        kem_case(OQS_KEM_alg_ml_kem_1024, s);
    printf("};\n");
    printf("struct mcev { unsigned seed; const char *keygen_rnd, *encaps_rnd, *pk_sha3, *sk_head, *sk_s_sha3, *ct, "
           "*ss, *ss_reject; };\n");
    printf("static const struct mcev mce_vectors[] = {\n");
    for (unsigned s = 1; s <= 3; s++) /* encapsulation draws 3, 1 and 2 blocks */
        mce_case(s);
    printf("};\n");
    printf("struct sntrupv { unsigned seed; int zero_g; size_t keygen_len, encaps_len; const char *pk_sha3, *sk_sha3, "
           "*ct_sha3, *ss, *ss_reject; };\n");
    printf("static const struct sntrupv sntrup761_vectors[] = {\n");
    for (unsigned s = 1; s <= 3; s++)
        sntrup_case(s, 0);
    sntrup_case(4, 1);
    printf("};\n");
    (void)stream_used;
    return 0;
}
