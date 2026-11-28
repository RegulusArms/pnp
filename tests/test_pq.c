/* Unit tests of PNP Remote's primitives (todo/pubkey.md): SHA-3/SHAKE so far. Expected values come from
 * implementations independent of pnp's C code (tests/pq_vectors.py writes tests/pq_vectors.h) and from FIPS 202's
 * published examples. Prints PASS/FAIL lines; exits with the number of failures. */
#define _GNU_SOURCE
#include "keccak.h"

#include <stdio.h>
#include <string.h>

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

int main(void)
{
    test_keccak();
    return fails;
}
