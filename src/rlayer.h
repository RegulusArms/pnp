/* The two layers of a PNP Remote package (docs/remote.md "Two layers", docs/remote-format.md "Packages"), each run in
 * a process of its own. Computationally secure only, never part of the P = NP claim.
 *
 * The four KEMs are split between two layers that encrypt one inside the other, so reading a package still needs
 * all four broken, as before, but now also two separate pieces of code to fail:
 *   inner: FrodoKEM + ML-KEM -> SHAKE256 combiner -> ChaCha20, the one-time MAC (mac.c)
 *   outer: Classic McEliece + X25519 -> keyed-BLAKE2b combiner (no Keccak in it) -> BLAKE2b keystream, keyed
 *          BLAKE2b tags
 * Each layer's key exists only in its own process (rl_start forks them), which has no files open but its two pipes
 * (and, when encrypting, the random sources) and a seccomp filter allowing little more than reading and writing
 * them. A bug in one layer's code, or in the main process's parsing, then can't reach the other layer's key. */
#ifndef PNP_RLAYER_H
#define PNP_RLAYER_H

#include "remote.h"

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum { RL_INNER = 0, RL_OUTER = 1 };

#define RL_TAG 16 /* each layer's tag, on the sealed header and on the container */

/* inner keys: ChaCha20 key (32), the container's one-time MAC key (32) and tag pad (16), the sealed header's MAC
 * key (32) and tag pad (16) */
#define RL_IKEYS 128
/* outer keys: keystream key (32), the container's tag key (32), the sealed header's tag key (32) */
#define RL_OKEYS 96

/* The combiners and the outer keystream, exported for the known-answer tests (tests/test_pq.c). pkh: SHA3-256 of
 * each post-quantum public key (McEliece, FrodoKEM, ML-KEM), as a slot stores them. */
int rl_combine_inner(uint8_t k[RL_IKEYS], const uint8_t ss_fr[32], const uint8_t ss_ml[32],
                     const uint8_t hdr[RM2_PKG_HDR], const uint8_t pkh[96]); /* -1: unusable MAC key (2^-125) */
void rl_combine_outer(uint8_t k[RL_OKEYS], const uint8_t ss_mce[32], const uint8_t ss_x[32],
                      const uint8_t hdr[RM2_PKG_HDR], const uint8_t pkh[96], const uint8_t xpk[32]);
/* block number ctr (64 bytes) of the outer keystream: keyed BLAKE2b-512(key, nonce || LE64(ctr)) */
void rl_outer_block(uint8_t out[64], const uint8_t key[32], uint8_t nonce, uint64_t ctr);

/* the operations a layer process does (rl_call's op) */
enum {
    RL_ENCAPS = 1, /* in: the layer's public keys -> out: its ciphertexts (inner FrodoKEM || ML-KEM; outer
                    * McEliece || X25519 ephemeral key) */
    RL_BIND,       /* in: clear header || pkh (96) || recipient's X25519 key: the combiner (after RL_ENCAPS) */
    RL_DECAPS,     /* in: the layer's private keys || clear header || pkh: decapsulate and combine */
    RL_BEGIN,      /* start a pass over the container: the stream from 0, the tag over the clear header */
    RL_ENC,        /* in: bytes -> out: encrypted (the tag covers the output) */
    RL_DEC,        /* in: bytes -> out: decrypted (the tag covers the input) */
    RL_MAC,        /* in: bytes: the tag covers them, nothing out */
    RL_SEAL,       /* in: sealed header -> out: encrypted || its tag */
    RL_UNSEAL,     /* in: encrypted sealed header || its tag -> out: decrypted, or RL_BADTAG */
    RL_FINAL,      /* in: nothing -> out: the container's tag; in: a tag -> 0 or RL_BADTAG */
#ifdef PNP_TEST
    RL_PROBE,      /* test builds: out: what the process can still do (PNP_TEST_PROBE) */
#endif
    RL_QUIT,
};

/* rl_call's results besides 0 (and -1: the process stopped, or couldn't be reached) */
enum { RL_FAIL = 1, RL_BADTAG, RL_LOWORDER, RL_BADKEY, RL_UNUSABLE };

struct rl_link {
    pid_t pid;
    int to, from; /* our ends of its two pipes */
};
struct rl_pair {
    struct rl_link l[2];
    int started, pipe_set;
    struct sigaction oldpipe; /* SIGPIPE's handler before rl_start */
};

/* Forks the two layer processes. rng: the random sources, for encrypting (their files stay open in the children);
 * NULL when decrypting. 0, or -1 with err. */
int rl_start(struct rl_pair *p, struct pnp_rng *rng, char *err, size_t errlen);
/* One operation in layer role's process: in1 || in2 go in, up to outcap bytes come back (*outlen). Returns 0, an
 * RL_* result (err holds the layer's reason), or -1 (err says why). */
int rl_call(struct rl_pair *p, int role, int op, const void *in1, size_t len1, const void *in2, size_t len2,
            void *out, size_t outcap, size_t *outlen, char *err, size_t errlen);
/* Ends both processes (each wipes its keys) and waits for them. Safe to call more than once. */
void rl_stop(struct rl_pair *p);

#endif
