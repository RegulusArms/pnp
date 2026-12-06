/* The two layers of a PNP Remote package (docs/remote.md "Two layers", docs/remote-format.md "Packages"), each run in
 * a process of its own. Computationally secure only, never part of the P = NP claim.
 *
 * The KEMs are split between two layers that encrypt one inside the other, so reading a package needs every KEM
 * broken, and also two separate pieces of code to fail:
 *   inner: FrodoKEM + ML-KEM -> SHAKE256 combiner -> ChaCha20, the one-time MAC (mac.c)
 *   outer: Classic McEliece + sntrup1277 + ECDH P-384 -> keyed-BLAKE2b combiner -> BLAKE2b keystream, keyed BLAKE2b
 *          tags. Its own steps (rlayer_outer.c) use no Keccak, nor do sntrup1277 and P-384, so a flaw in pnp's
 *          Keccak (under FrodoKEM, ML-KEM, McEliece and the inner combiner) still leaves sntrup1277 to break.
 *
 * Three tiers of processes:
 *   main          reads and writes the files, signs and checks signatures, passes chunks through the layers.
 *   layer parent  one per layer, forked by rl_boot at the very start of a run (the interactive mode's too), before
 *                 any secret exists in main: before a passphrase is typed, a key file read or an identity
 *                 unlocked. It never touches package data: for each package it forks a worker and waits for it.
 *   worker        one per layer per package: it gets that layer's private keys (or public keys) over its pipe,
 *                 does the package's work, wipes, answers RL_END and exits. Whatever the KEMs' code leaves on its
 *                 stack or in its memory goes with it, so the next package (in a long interactive session) starts
 *                 in a clean copy of the parent.
 * Each layer's keys exist only in its own worker. Main still holds the bundle slot's private keys while it reads
 * them (before handing each layer its two), and the identity key it signs with.
 *
 * Each process has no files open but its two pipes (and, for encrypting, the random sources, opened before the
 * fork) and a seccomp filter allowing little more than reading and writing them; the parent may also fork and wait,
 * the worker can't. A bug in one layer's code, or in main's parsing, then can't reach the other layer's key.
 *
 * The pipes: every frame is op or status (1 byte), LE32 length, LE32 counter, then the bytes. Frames to a layer's
 * parent (RL_PACKAGE, RL_QUIT, test builds' RL_PROBE between packages) carry the parent's counter, one more per
 * frame; a package's frames carry the worker's own, from 0. Each reply echoes its request's counter, and a request
 * whose counter isn't one more than the last is refused (the layer exits): a frame read out of step stops the run
 * ("restart pnp") instead of being taken for another. "One more" is modulo 2^32: 0xffffffff is followed by 0, an
 * ordinary step (about 4.3 billion calls in one session would be needed to get there).
 * Two rules keep a frame from reaching the wrong process, since a layer's parent and its worker share one pipe:
 *   - the parent never reads the pipe while a worker is alive: the worker, not the parent, answers RL_PACKAGE, and
 *     the parent then only waits for it to exit;
 *   - a worker that has sent its RL_END reply never reads again: the next frame (RL_PACKAGE) is the parent's.
 * A worker that ends any other way (an error exit, a signal, a crash) makes its parent exit too, and main then sees
 * the pipes close: the pair is dead for the rest of the run (rl_get returns NULL), never restarted late. */
#ifndef PNP_RLAYER_H
#define PNP_RLAYER_H

#include "blake2b.h"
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

/* What the combiners bind besides the secrets and the clear header (RL_BIND's tail): pkh, SHA3-256 of each of
 * McEliece's, FrodoKEM's, ML-KEM's and HQC's public keys, as a slot stores them (RM_PKH), then the recipient's
 * sntrup1277 and P-384 public keys, whole */
#define RL_BIND_LEN (RM_PKH + PNP_SNTRUP1277_PK + PNP_P384_PK)
/* the inner layer's RL_ENCAPS: FrodoKEM's, ML-KEM's and HQC's public keys in (a key set's order), their ciphertexts
 * out (the clear header's) */
#define RL_IPK (PNP_FRODO_PK + PNP_MLKEM_PK + PNP_HQC_PK)
#define RL_ICT (PNP_FRODO_CT + PNP_MLKEM_CT + PNP_HQC_CT)
/* the outer layer's RL_ENCAPS answer: McEliece's ciphertext || sntrup1277's || the ephemeral P-384 key */
#define RL_OCT (PNP_MCE_CT + PNP_SNTRUP1277_CT + PNP_P384_PK)

/* The combiners and the outer keystream, exported for the known-answer tests (tests/test_pq.c). */
int rl_combine_inner(uint8_t k[RL_IKEYS], const uint8_t ss_fr[32], const uint8_t ss_ml[32], const uint8_t ss_hq[32],
                     const uint8_t hdr[RM_PKG_HDR], const uint8_t bind[RL_BIND_LEN]); /* -1: unusable MAC key (2^-125) */

/* ---- the outer layer's own steps (rlayer_outer.c): no Keccak in any of them (tests/run.sh checks the object file
 * with nm, and test builds trap a Keccak call in the outer worker outside McEliece's) */
void rl_combine_outer(uint8_t k[RL_OKEYS], const uint8_t ss_mce[32], const uint8_t ss_nt[32],
                      const uint8_t ss_p[PNP_P384_SS], const uint8_t hdr[RM_PKG_HDR], const uint8_t bind[RL_BIND_LEN]);
/* block number ctr (64 bytes) of the outer keystream: keyed BLAKE2b-512(key, nonce || LE64(ctr)) */
void rl_outer_block(uint8_t out[64], const uint8_t key[32], uint8_t nonce, uint64_t ctr);
/* the outer keystream, one keyed BLAKE2b compression per 64 bytes (the key block is compressed once, in keyed) */
struct rl_ostream {
    struct pnp_blake2b keyed;
    uint64_t ctr;
    uint8_t nonce, blk[64];
    unsigned used; /* bytes of blk used; 64 = need the next block */
};
void rl_os_init(struct rl_ostream *o, const uint8_t key[32], uint8_t nonce);
void rl_os_xor(struct rl_ostream *o, uint8_t *buf, size_t n);
/* the outer tags: keyed BLAKE2b-128 (the container's, fed as it goes; the sealed header's, at once) */
void rl_otag_init(struct pnp_blake2b *t, const uint8_t key[32]);
void rl_otag(uint8_t t[RL_TAG], const uint8_t key[32], const uint8_t *m, size_t n);
struct pnp_rng;
/* sntrup1277 and ECDH P-384 for one package, to the recipient's keys nt_pk and p_pk: out gets sntrup1277's
 * ciphertext || the ephemeral P-384 key, ss_nt and ss_p the two secrets, esk the ephemeral scalar (the caller wipes
 * it, once the cross-check build has used it). 0, RL_SOURCE (a random source failed: err), RL_BADKEY (nt_pk doesn't
 * encode back to itself) or RL_BADPOINT (p_pk isn't a point pnp reads). */
int rl_outer_encaps(struct pnp_rng *rng, uint8_t *out, uint8_t ss_nt[32], uint8_t ss_p[PNP_P384_SS],
                    uint8_t esk[PNP_P384_SK], const uint8_t *nt_pk, const uint8_t *p_pk, char *err, size_t errlen);
/* the other side: nt_sk and p_sk the slot's keys, nt_ct and epk from the clear header; nt_pk and p_pk get the
 * recipient's public keys back (sntrup1277's is inside its private key; P-384's is recomputed). 0, RL_BADKEY (p_sk
 * out of range: a damaged key) or RL_BADPOINT (epk isn't a point pnp reads). */
int rl_outer_decaps(uint8_t ss_nt[32], uint8_t ss_p[PNP_P384_SS], uint8_t *nt_pk, uint8_t *p_pk, const uint8_t *nt_sk,
                    const uint8_t *p_sk, const uint8_t *nt_ct, const uint8_t *epk);

/* the operations a layer process does (rl_call's op) */
enum {
    RL_ENCAPS = 1, /* in: the layer's public keys -> out: its ciphertexts (inner FrodoKEM || ML-KEM || HQC; outer
                    * McEliece || sntrup1277 || the ephemeral P-384 key) */
    RL_BIND,       /* in: clear header || RL_BIND_LEN bytes: the combiner (after RL_ENCAPS) */
    RL_DECAPS,     /* in: the layer's private keys || clear header || pkh (RM_PKH): decapsulate and combine (inner:
                    * FrodoKEM's || ML-KEM's || HQC's; outer: McEliece's || sntrup1277's || the P-384 scalar) */
    RL_BEGIN,      /* start a pass over the container: the stream from 0, the tag over the clear header */
    RL_ENC,        /* in: bytes -> out: encrypted (the tag covers the output) */
    RL_DEC,        /* in: bytes -> out: decrypted (the tag covers the input) */
    RL_MAC,        /* in: bytes: the tag covers them, nothing out */
    RL_SEAL,       /* in: sealed header -> out: encrypted || its tag */
    RL_UNSEAL,     /* in: encrypted sealed header || its tag -> out: decrypted, or RL_BADTAG */
    RL_FINAL,      /* in: nothing -> out: the container's tag; in: a tag -> 0 or RL_BADTAG */
    RL_RESET,      /* the worker wipes its keys, stream and tag state and buffers, and goes on reading (sent at the
                    * start of every package, as a guard) */
    RL_END,        /* the worker wipes, answers and exits, without reading again (the end of every package) */
    RL_PACKAGE,    /* to a layer's parent: fork a worker for one package (the worker answers) */
    RL_QUIT,       /* to a layer's parent: exit */
#ifdef PNP_TEST
    RL_PROBE,      /* test builds: what the process can reach, a scan of its memory, or a dump of it */
#endif
};

/* rl_call's results besides 0 (and -1: the pair has stopped, or couldn't be reached; err says so) */
enum {
    RL_FAIL = 1, RL_BADTAG, RL_BADPOINT, RL_BADKEY, RL_UNUSABLE,
    RL_SOURCE, /* a random source failed while the worker used it: the pair is stopped for the rest of the run */
    RL_NOFORK, /* the parent couldn't fork a worker (RL_PACKAGE): this package fails, the pair goes on */
};

struct pnp_rng;
struct rl_pair;

/* Forks the two layer parents. Call it before anything secret exists in the process, and before any thread. rng:
 * the random sources for encrypting, already open and start-up tested (their descriptors stay open in the layers);
 * NULL when this run only decrypts. 0, or -1 with err. Once per run. */
int rl_boot(struct pnp_rng *rng, char *err, size_t errlen);
/* The pair, or NULL when it was never started or has stopped. */
struct rl_pair *rl_get(void);
/* Ends both layer parents and waits for them; SIGPIPE's old handler comes back. Safe to call more than once. */
void rl_shutdown(void);
/* Whether the pair was booted with random sources (for encrypting). */
int rl_has_rng(const struct rl_pair *p);

/* The start of one package: each parent forks a worker (RL_PACKAGE), then each worker is reset. 0, or -1 with err
 * (RL_NOFORK's error, after which the pair goes on, or the pair has stopped). Always call rl_end afterwards, also on
 * failure: it ends whichever worker was started. */
int rl_package(struct rl_pair *p, char *err, size_t errlen);
/* The end of one package: RL_END to each worker that exists (each wipes and exits). A worker that doesn't answer
 * properly stops the pair. */
void rl_end(struct rl_pair *p);
/* One operation in layer role's worker: in1 || in2 go in, up to outcap bytes come back (*outlen). Returns 0, an
 * RL_* result (err holds the layer's reason), or -1 (the pair has stopped: err says why, and "restart pnp"). The
 * exchange always runs to its end (a Ctrl-C doesn't cut it short; callers check pnp_stop between calls), so the
 * pipes stay in step. */
int rl_call(struct rl_pair *p, int role, int op, const void *in1, size_t len1, const void *in2, size_t len2,
            void *out, size_t outcap, size_t *outlen, char *err, size_t errlen);

/* test builds: 32 bytes beside a secret buffer for a marker (rl_test_mark); none in the shipped build */
#ifdef PNP_TEST
#define RL_TAIL 32
#else
#define RL_TAIL 0
#endif

#ifdef PNP_TEST
/* Test builds (tests/remote/pkg.sh "memory"): marker id's 32 random bytes are written to tail (32 bytes beside a
 * secret buffer) and remembered with their address; rl_scan then asks each layer process whether any marker it may
 * not hold is in its memory (PNP_TEST_LAYER_SCAN). */
enum { RL_MK_FRODO, RL_MK_MLKEM, RL_MK_MCE, RL_MK_SNTRUP, RL_MK_P384, RL_MK_BKEY, RL_MK_ID, RL_MK_N };
void rl_test_mark(int id, void *tail);
/* where: a word for the output ("start", "end"); prints one line per worker */
void rl_scan(struct rl_pair *p, const char *where);
/* PNP_TEST_LAYER_PROBE: each worker says what it can still open and which files it has open */
void rl_probe(struct rl_pair *p);
/* PNP_TEST_LAYER_DUMP=DIR: each worker's writable memory at the start of package i (before it has read any of it),
 * and each parent's after it, to DIR/worker-ROLE-i.dump and DIR/parent-ROLE-i.dump (tests/remote/layers.sh) */
void rl_dump(struct rl_pair *p, int parent, const char *dir, int i);
#endif

#endif
