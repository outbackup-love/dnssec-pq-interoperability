/*
 * mtl_native_reuse.h - experimental bounded exact-input native MTLINT reuse.
 *
 * LADDER LONGING / STREAM B5 native experiment.  NOT production code.
 *
 * This library keeps the frozen toolkit's hash primitives verbatim (the
 * implementation file includes ../reference/toolkit/csrc/mtlcshake.c) and
 * adds a single-threaded, fixed-capacity, exact-input LRU memo for interior
 * MTL draft-07 Merkle nodes.  A memo key is the COMPLETE 80-byte MTLINT
 * plaintext
 *
 *     sid32 || be64(li) || be64(ri) || left16 || right16
 *
 * and lookup requires memcmp() equality over all 80 bytes.  Leaf (MTLLEAF)
 * hashes are never memoised: they include the signed message and randomizer
 * and are recomputed on every request.
 *
 * Contexts are not thread-safe.  Use one context per thread.
 */
#ifndef MTL_NATIVE_REUSE_H
#define MTL_NATIVE_REUSE_H

#include <stdint.h>
#include <stddef.h>

/*
 * When this header is included by mtl_native_reuse.c, the frozen .c file was
 * included first and already defines mtl_counts_t and mtl_proof_desc_t (a
 * second include of mtlcshake.h would redefine those types).  External users
 * get the frozen declarations from the reference header.
 */
#ifndef MTL_NATIVE_REUSE_USE_INCLUDED_TYPES
#include "../reference/toolkit/csrc/mtlcshake.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Same numeric codes as the frozen mtl_proof_root()/_proof_root_impl(). */
#define MTL_REUSE_PROOF_OK 0
#define MTL_REUSE_ERR_ARGS (-1)
#define MTL_REUSE_ERR_RANGE (-2)
#define MTL_REUSE_ERR_SIBS (-3)
#define MTL_REUSE_ERR_RUNG (-4)
#define MTL_REUSE_MAX_SIBS 64
#define MTL_REUSE_KEY_BYTES 80
#define MTL_REUSE_VAL_BYTES 16

/* Largest accepted capacity: 2^30 entries.  Larger requests fail create()
 * (NULL) and table_bytes() returns 0. */
#define MTL_REUSE_MAX_ENTRIES ((uint64_t)1 << 30)

typedef struct mtl_reuse_ctx mtl_reuse_ctx;

typedef struct {
    uint64_t proof_calls;      /* mtl_reuse_proof_root / batch item calls */
    uint64_t leaf_hashes;      /* MTLLEAF hashes actually computed */
    uint64_t lookups;          /* interior-node memo lookups */
    uint64_t hits;             /* lookup served from the table */
    uint64_t misses;           /* lookup not served (incl. disabled cache) */
    uint64_t inserts;          /* entries inserted (including re-inserts) */
    uint64_t evictions;        /* LRU evictions */
    uint64_t clears;           /* mtl_reuse_clear calls */
    uint64_t cleared_entries;  /* live entries discarded by clear calls */
    uint64_t cshake_calls;     /* == leaf_hashes + misses */
    uint64_t keccak_f;         /* permutations actually performed */
    uint64_t prefix_keccak_f;  /* prefix setup at load (2) */
    uint64_t errors;           /* negative return codes reported */
    uint64_t max_entries;      /* configured capacity */
    uint64_t entries;          /* current live entries */
    uint64_t peak_entries;     /* peak live entries since create/reset */
    uint64_t table_bytes;      /* exact table region bytes */
    uint64_t alloc_calls;      /* allocations performed at create (1) */
    uint64_t alloc_bytes;      /* total bytes allocated at create */
    uint64_t lookup_probes;    /* total bucket slots examined by probes */
} mtl_reuse_stats_t;

/*
 * Exact table-region size for a capacity, without creating a context:
 *
 *   max_entries == 0            -> 0 (cache disabled, no table)
 *   max_entries > 2^30          -> 0 (invalid)
 *   cap_buckets = max(16, next_pow2(2 * max_entries))
 *   table_bytes = cap_buckets * sizeof(uint32_t)
 *               + max_entries * sizeof(mtl_reuse_entry_t)
 *
 * mtl_reuse_entry_t is { uint8_t key[80]; uint8_t val[16]; int32_t prev,
 * int32_t next; uint8_t used; } -> 108 bytes on LP64 (4-byte alignment).
 * The bucket array has a multiple-of-64 byte length, so the entry array needs
 * no padding.  create() performs one calloc of
 * sizeof(mtl_reuse_ctx) + table_bytes.
 */
size_t mtl_reuse_table_bytes(uint64_t max_entries);
size_t mtl_reuse_ctx_bytes(void);
size_t mtl_reuse_entry_bytes(void);

mtl_reuse_ctx *mtl_reuse_create(uint64_t max_entries);
void mtl_reuse_destroy(mtl_reuse_ctx *ctx);
void mtl_reuse_clear(mtl_reuse_ctx *ctx);
void mtl_reuse_reset_stats(mtl_reuse_ctx *ctx);

/*
 * Memoised interior node: on hit copies the 16-byte cached value; on miss
 * computes the frozen MTLINT hash of the 80-byte key, inserts it when the
 * cache is enabled, and copies the result.  max_entries == 0 is a
 * pass-through: lookups and misses are counted, hits stay 0, no insertion.
 * Returns 0 or MTL_REUSE_ERR_ARGS (-1).
 */
int mtl_reuse_mtlint(mtl_reuse_ctx *ctx,
                     const uint8_t sid32[32], uint64_t li, uint64_t ri,
                     const uint8_t first16[16], const uint8_t second16[16],
                     uint8_t out16[16]);

/*
 * Whole-proof root with the exact argument and return semantics of the
 * frozen mtl_proof_root().  Leaf hash is recomputed every call; each of the
 * nsibs internal folds goes through the memo.  Returns 0 and writes out16 on
 * success; negative codes mean the frozen function would also fail:
 * -1 args, -2 range, -3 nsibs > 64, -4 final (li, ri) != rung.
 */
int mtl_reuse_proof_root(mtl_reuse_ctx *ctx,
                         const uint8_t *sid32, const uint8_t *rand16,
                         uint64_t leaf, const uint8_t *msg, size_t msglen,
                         uint64_t rung_left, uint64_t rung_right,
                         const uint8_t *sibs16, size_t nsibs,
                         uint8_t *out16);

/*
 * Batch of proof descriptors (same mtl_proof_desc_t layout as the frozen
 * header).  Returns 0 when all descriptors succeed, else the number of
 * failed descriptors; results[i] (optional) receives each rc.  A NULL descs
 * with count > 0 returns -1, with count == 0 returns 0 (frozen convention).
 */
int mtl_reuse_proof_roots_batch(mtl_reuse_ctx *ctx,
                                const mtl_proof_desc_t *descs, size_t count,
                                int *results);

int mtl_reuse_stats_get(const mtl_reuse_ctx *ctx, mtl_reuse_stats_t *out);

/*
 * Deterministic non-cryptographic bucket hash over an 80-byte MTLINT
 * plaintext.  Exposed so tests can construct bucket collisions; it is not
 * used for correctness (lookups still require exact 80-byte equality).
 */
uint64_t mtl_reuse_bucket_hash(const uint8_t key80[80]);

#ifdef __cplusplus
}
#endif

#endif /* MTL_NATIVE_REUSE_H */
