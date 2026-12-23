/*
 * mtl_native_reuse.c - experimental bounded exact-input native MTLINT reuse.
 *
 * LADDER LONGING / STREAM B5 native experiment.  NOT production code.
 *
 * The frozen toolkit implementation is included verbatim so that the exact
 * MTLINT/MTLLEAF prefix states, proof_leaf_hash(), proof_int_hash(), the
 * global counters and the proof walk are shared by construction:
 *
 *     #include "../reference/toolkit/csrc/mtlcshake.c"
 *
 * On top of that this file adds a fixed-capacity, open-addressed hash table
 * with a true LRU list.  Keys are the complete 80-byte MTLINT plaintext and
 * a hit requires memcmp(key, 80) == 0, so a hash-slot collision can only
 * cost probe steps, never change a result.  Values are 16-byte node hashes.
 * Leaf hashes are never cached.  Single-threaded only.
 */
#include <stdlib.h>
#include <string.h>

#include "../reference/toolkit/csrc/mtlcshake.c"

/* mtlcshake.c already defined mtl_counts_t and mtl_proof_desc_t. */
#define MTL_NATIVE_REUSE_USE_INCLUDED_TYPES 1
#include "mtl_native_reuse.h"

#define MTL_REUSE_MIN_BUCKETS 16u

typedef struct {
    uint8_t key[MTL_REUSE_KEY_BYTES];
    uint8_t val[MTL_REUSE_VAL_BYTES];
    int32_t prev;   /* toward newer (head); -1 at head */
    int32_t next;   /* toward older (tail); -1 at tail */
    uint8_t used;
} mtl_reuse_entry_t;

struct mtl_reuse_ctx {
    uint32_t *bucket;          /* cap_buckets entries, 0 = empty, else slot+1 */
    mtl_reuse_entry_t *ent;    /* max_entries entries */
    uint32_t cap_buckets;
    uint64_t max_entries;
    int32_t head;              /* most recently used */
    int32_t tail;              /* least recently used */
    uint64_t count;            /* live entries */
    uint64_t table_alloc_bytes;
    uint64_t alloc_bytes;
    mtl_reuse_stats_t st;
};

/* ------------------------------------------------------------------ */
/* Table sizing                                                       */
/* ------------------------------------------------------------------ */

static uint32_t reuse_cap_buckets(uint64_t max_entries)
{
    uint64_t need;
    uint64_t cap = MTL_REUSE_MIN_BUCKETS;
    if (max_entries == 0)
        return 0;
    need = max_entries * 2;
    while (cap < need)
        cap <<= 1;
    return (uint32_t)cap;
}

size_t mtl_reuse_table_bytes(uint64_t max_entries)
{
    uint64_t bytes;
    uint32_t cap;
    if (max_entries == 0)
        return 0;
    if (max_entries > MTL_REUSE_MAX_ENTRIES)
        return 0;
    cap = reuse_cap_buckets(max_entries);
    bytes = (uint64_t)cap * (uint64_t)sizeof(uint32_t) +
            max_entries * (uint64_t)sizeof(mtl_reuse_entry_t);
    return (size_t)bytes;
}

size_t mtl_reuse_ctx_bytes(void)
{
    return sizeof(mtl_reuse_ctx);
}

size_t mtl_reuse_entry_bytes(void)
{
    return sizeof(mtl_reuse_entry_t);
}

/* ------------------------------------------------------------------ */
/* Context lifetime                                                   */
/* ------------------------------------------------------------------ */

mtl_reuse_ctx *mtl_reuse_create(uint64_t max_entries)
{
    size_t tb;
    size_t total;
    mtl_reuse_ctx *ctx;

    if (max_entries > MTL_REUSE_MAX_ENTRIES)
        return NULL;
    tb = mtl_reuse_table_bytes(max_entries);
    if (max_entries > 0 && tb == 0)
        return NULL;
    total = sizeof(mtl_reuse_ctx) + tb;
    ctx = (mtl_reuse_ctx *)calloc(1, total);
    if (!ctx)
        return NULL;
    ctx->max_entries = max_entries;
    ctx->head = -1;
    ctx->tail = -1;
    ctx->count = 0;
    ctx->table_alloc_bytes = (uint64_t)tb;
    ctx->alloc_bytes = (uint64_t)total;
    if (tb != 0) {
        uint8_t *base = (uint8_t *)ctx + sizeof(mtl_reuse_ctx);
        uint32_t cap = reuse_cap_buckets(max_entries);
        ctx->cap_buckets = cap;
        ctx->bucket = (uint32_t *)base;
        ctx->ent = (mtl_reuse_entry_t *)(base + (size_t)cap * sizeof(uint32_t));
        for (uint64_t i = 0; i < max_entries; i++) {
            ctx->ent[i].prev = -1;
            ctx->ent[i].next = -1;
            ctx->ent[i].used = 0;
        }
    }
    ctx->st.max_entries = max_entries;
    ctx->st.table_bytes = (uint64_t)tb;
    ctx->st.alloc_calls = 1;
    ctx->st.alloc_bytes = (uint64_t)total;
    return ctx;
}

void mtl_reuse_destroy(mtl_reuse_ctx *ctx)
{
    free(ctx);
}

void mtl_reuse_clear(mtl_reuse_ctx *ctx)
{
    uint64_t old;
    if (!ctx)
        return;
    old = ctx->count;
    if (ctx->max_entries != 0) {
        memset(ctx->bucket, 0,
               (size_t)ctx->cap_buckets * sizeof(uint32_t));
        for (uint64_t i = 0; i < ctx->max_entries; i++) {
            ctx->ent[i].used = 0;
            ctx->ent[i].prev = -1;
            ctx->ent[i].next = -1;
        }
        ctx->head = -1;
        ctx->tail = -1;
        ctx->count = 0;
    }
    ctx->st.clears++;
    ctx->st.cleared_entries += old;
}

void mtl_reuse_reset_stats(mtl_reuse_ctx *ctx)
{
    uint64_t cur;
    if (!ctx)
        return;
    cur = ctx->count;
    memset(&ctx->st, 0, sizeof(ctx->st));
    ctx->st.max_entries = ctx->max_entries;
    ctx->st.entries = cur;
    ctx->st.peak_entries = cur;
    ctx->st.table_bytes = ctx->table_alloc_bytes;
    ctx->st.alloc_calls = 1;
    ctx->st.alloc_bytes = ctx->alloc_bytes;
}

int mtl_reuse_stats_get(const mtl_reuse_ctx *ctx, mtl_reuse_stats_t *out)
{
    if (!ctx || !out)
        return MTL_REUSE_ERR_ARGS;
    *out = ctx->st;
    out->max_entries = ctx->max_entries;
    out->entries = ctx->count;
    out->peak_entries = ctx->st.peak_entries;
    out->table_bytes = ctx->table_alloc_bytes;
    out->alloc_calls = 1;
    out->alloc_bytes = ctx->alloc_bytes;
    out->prefix_keccak_f = g_prefix_setup_keccak_f;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Key construction, bucket hash, probes                              */
/* ------------------------------------------------------------------ */

/* Non-cryptographic bucket hash.  Correctness relies only on memcmp. */
static uint64_t reuse_key_hash(const uint8_t key[MTL_REUSE_KEY_BYTES])
{
    uint64_t h = 1469598103934665603ULL;
    for (int i = 0; i < MTL_REUSE_KEY_BYTES; i++) {
        h ^= (uint64_t)key[i];
        h *= 1099511628211ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

uint64_t mtl_reuse_bucket_hash(const uint8_t key80[MTL_REUSE_KEY_BYTES])
{
    return reuse_key_hash(key80);
}

/* Exact MTLINT plaintext: sid || be64(li) || be64(ri) || first || second. */
static void reuse_build_key(uint8_t key[MTL_REUSE_KEY_BYTES],
                            const uint8_t *sid32, uint64_t li, uint64_t ri,
                            const uint8_t *first16, const uint8_t *second16)
{
    memcpy(key, sid32, 32);
    proof_store64_be(key + 32, li);
    proof_store64_be(key + 40, ri);
    memcpy(key + 48, first16, 16);
    memcpy(key + 64, second16, 16);
}

/* Return entry slot for an exact 80-byte key match, or -1. */
static int32_t reuse_bucket_find(mtl_reuse_ctx *ctx, const uint8_t *key,
                                 uint64_t h)
{
    uint32_t mask = ctx->cap_buckets - 1;
    uint32_t idx = (uint32_t)h & mask;
    for (uint32_t step = 0; step < ctx->cap_buckets; step++) {
        uint32_t b = ctx->bucket[idx];
        ctx->st.lookup_probes++;
        if (b == 0)
            return -1;
        uint32_t slot = b - 1;
        if (memcmp(ctx->ent[slot].key, key, MTL_REUSE_KEY_BYTES) == 0)
            return (int32_t)slot;
        idx = (idx + 1) & mask;
    }
    return -1;
}

/* Insert a slot whose key is not already present (caller did a miss). */
static void reuse_bucket_put(mtl_reuse_ctx *ctx, uint32_t slot,
                             uint64_t h)
{
    uint32_t mask = ctx->cap_buckets - 1;
    uint32_t idx = (uint32_t)h & mask;
    for (uint32_t step = 0; step < ctx->cap_buckets; step++) {
        ctx->st.lookup_probes++;
        if (ctx->bucket[idx] == 0) {
            ctx->bucket[idx] = slot + 1;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

/* Delete by key using backward-shift so no tombstones accumulate. */
static void reuse_bucket_erase(mtl_reuse_ctx *ctx, const uint8_t *key,
                               uint64_t h)
{
    uint32_t mask = ctx->cap_buckets - 1;
    uint32_t idx = (uint32_t)h & mask;
    for (uint32_t step = 0; step < ctx->cap_buckets; step++) {
        uint32_t b = ctx->bucket[idx];
        ctx->st.lookup_probes++;
        if (b == 0)
            return;
        uint32_t slot = b - 1;
        if (memcmp(ctx->ent[slot].key, key, MTL_REUSE_KEY_BYTES) == 0) {
            uint32_t hole = idx;
            uint32_t cur = (idx + 1) & mask;
            for (uint32_t n = 0; n < ctx->cap_buckets; n++) {
                uint32_t cb = ctx->bucket[cur];
                ctx->st.lookup_probes++;
                if (cb == 0) {
                    ctx->bucket[hole] = 0;
                    return;
                }
                uint32_t cslot = cb - 1;
                uint64_t ch = reuse_key_hash(ctx->ent[cslot].key);
                uint32_t home = (uint32_t)ch & mask;
                uint32_t dist_cur = (cur - home) & mask;
                uint32_t dist_hole = (hole - home) & mask;
                if (dist_hole < dist_cur) {
                    ctx->bucket[hole] = cb;
                    ctx->bucket[cur] = 0;
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            ctx->bucket[hole] = 0;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

/* ------------------------------------------------------------------ */
/* LRU list (head = MRU, tail = LRU)                                  */
/* ------------------------------------------------------------------ */

static void reuse_lru_unlink(mtl_reuse_ctx *ctx, int32_t i)
{
    int32_t p = ctx->ent[i].prev;
    int32_t n = ctx->ent[i].next;
    if (p >= 0)
        ctx->ent[p].next = n;
    else
        ctx->head = n;
    if (n >= 0)
        ctx->ent[n].prev = p;
    else
        ctx->tail = p;
    ctx->ent[i].prev = -1;
    ctx->ent[i].next = -1;
}

static void reuse_lru_push_head(mtl_reuse_ctx *ctx, int32_t i)
{
    ctx->ent[i].prev = -1;
    ctx->ent[i].next = ctx->head;
    if (ctx->head >= 0)
        ctx->ent[ctx->head].prev = i;
    ctx->head = i;
    if (ctx->tail < 0)
        ctx->tail = i;
}

/* ------------------------------------------------------------------ */
/* Memoised MTLINT interior node                                      */
/* ------------------------------------------------------------------ */

static int reuse_mtlint_core(mtl_reuse_ctx *ctx, const uint8_t *sid32,
                             uint64_t li, uint64_t ri,
                             const uint8_t *first16,
                             const uint8_t *second16, uint8_t *out16)
{
    uint8_t key[MTL_REUSE_KEY_BYTES];
    uint64_t kf = 0;

    if (!ctx || !sid32 || !first16 || !second16 || !out16)
        return MTL_REUSE_ERR_ARGS;
    reuse_build_key(key, sid32, li, ri, first16, second16);
    ctx->st.lookups++;

    if (ctx->max_entries == 0) {
        /* Disabled pass-through: lookup counted, miss counted, no insert. */
        ctx->st.misses++;
        proof_int_hash(sid32, li, ri, first16, second16, out16, &kf);
        ctx->st.keccak_f += kf;
        ctx->st.cshake_calls++;
        CS_GLOBAL_ADD(1);
        return MTL_REUSE_PROOF_OK;
    }

    uint64_t h = reuse_key_hash(key);
    int32_t slot = reuse_bucket_find(ctx, key, h);
    if (slot >= 0) {
        ctx->st.hits++;
        memcpy(out16, ctx->ent[slot].val, MTL_REUSE_VAL_BYTES);
        if (ctx->head != slot) {
            reuse_lru_unlink(ctx, slot);
            reuse_lru_push_head(ctx, slot);
        }
        return MTL_REUSE_PROOF_OK;
    }

    ctx->st.misses++;
    uint8_t val[MTL_REUSE_VAL_BYTES];
    proof_int_hash(sid32, li, ri, first16, second16, val, &kf);
    ctx->st.keccak_f += kf;
    ctx->st.cshake_calls++;
    CS_GLOBAL_ADD(1);

    int32_t ins;
    if (ctx->count < ctx->max_entries) {
        ins = (int32_t)ctx->count;
        ctx->count++;
        ctx->ent[ins].used = 1;
        if (ctx->count > ctx->st.peak_entries)
            ctx->st.peak_entries = ctx->count;
    } else {
        ins = ctx->tail;
        uint64_t old_h = reuse_key_hash(ctx->ent[ins].key);
        reuse_bucket_erase(ctx, ctx->ent[ins].key, old_h);
        reuse_lru_unlink(ctx, ins);
        ctx->st.evictions++;
        ctx->ent[ins].used = 1;
    }
    ctx->st.inserts++;
    memcpy(ctx->ent[ins].key, key, MTL_REUSE_KEY_BYTES);
    memcpy(ctx->ent[ins].val, val, MTL_REUSE_VAL_BYTES);
    memcpy(out16, val, MTL_REUSE_VAL_BYTES);
    reuse_lru_push_head(ctx, ins);
    reuse_bucket_put(ctx, (uint32_t)ins, h);
    return MTL_REUSE_PROOF_OK;
}

int mtl_reuse_mtlint(mtl_reuse_ctx *ctx, const uint8_t sid32[32],
                     uint64_t li, uint64_t ri, const uint8_t first16[16],
                     const uint8_t second16[16], uint8_t out16[16])
{
    if (!ctx)
        return MTL_REUSE_ERR_ARGS;
    int rc = reuse_mtlint_core(ctx, sid32, li, ri, first16, second16, out16);
    if (rc < 0)
        ctx->st.errors++;
    return rc;
}

/* ------------------------------------------------------------------ */
/* Whole-proof root walk (mirrors frozen proof_root_core)             */
/* ------------------------------------------------------------------ */

static int reuse_root_fail(mtl_reuse_ctx *ctx, int rc)
{
    ctx->st.errors++;
    return rc;
}

static int reuse_proof_root_core(mtl_reuse_ctx *ctx, const uint8_t *sid32,
                                 const uint8_t *rand16, uint64_t leaf,
                                 const uint8_t *msg, size_t msglen,
                                 uint64_t rung_left, uint64_t rung_right,
                                 const uint8_t *sibs16, size_t nsibs,
                                 uint8_t *out16)
{
    uint64_t kf = 0;

    ctx->st.proof_calls++;
    if (!sid32 || !rand16 || !out16)
        return reuse_root_fail(ctx, MTL_PROOF_ERR_ARGS);
    if (msglen && !msg)
        return reuse_root_fail(ctx, MTL_PROOF_ERR_ARGS);
    if (nsibs > MTL_PROOF_MAX_SIBS)
        return reuse_root_fail(ctx, MTL_PROOF_ERR_SIBS);
    if (nsibs && !sibs16)
        return reuse_root_fail(ctx, MTL_PROOF_ERR_ARGS);
    if (rung_left > rung_right || leaf < rung_left || leaf > rung_right)
        return reuse_root_fail(ctx, MTL_PROOF_ERR_RANGE);

    uint8_t h[16];
    uint8_t next[16];
    proof_leaf_hash(sid32, rand16, leaf, msg, msglen, h, &kf);
    ctx->st.leaf_hashes++;
    ctx->st.cshake_calls++;
    CS_GLOBAL_INC();
    ctx->st.keccak_f += kf;

    uint64_t li = leaf;
    uint64_t ri = leaf;
    uint64_t offset = leaf - rung_left;
    for (size_t k = 1; k <= nsibs; k++) {
        const uint8_t *sib = sibs16 + 16 * (k - 1);
        uint64_t mid;
        if (k == MTL_PROOF_MAX_SIBS) {
            li = 0;
            ri = UINT64_MAX;
            mid = 1ULL << 63;
        } else {
            uint64_t size_k = 1ULL << k;
            uint64_t start = rung_left + (offset & ~(size_k - 1));
            li = start;
            ri = start + size_k - 1;
            mid = start + (size_k >> 1);
        }
        int rc;
        if (leaf < mid)
            rc = reuse_mtlint_core(ctx, sid32, li, ri, h, sib, next);
        else
            rc = reuse_mtlint_core(ctx, sid32, li, ri, sib, h, next);
        if (rc < 0)
            return reuse_root_fail(ctx, rc);
        memcpy(h, next, 16);
    }
    if (li != rung_left || ri != rung_right)
        return reuse_root_fail(ctx, MTL_PROOF_ERR_RUNG);
    memcpy(out16, h, 16);
    return MTL_REUSE_PROOF_OK;
}

int mtl_reuse_proof_root(mtl_reuse_ctx *ctx, const uint8_t *sid32,
                         const uint8_t *rand16, uint64_t leaf,
                         const uint8_t *msg, size_t msglen,
                         uint64_t rung_left, uint64_t rung_right,
                         const uint8_t *sibs16, size_t nsibs, uint8_t *out16)
{
    if (!ctx)
        return MTL_REUSE_ERR_ARGS;
    return reuse_proof_root_core(ctx, sid32, rand16, leaf, msg, msglen,
                                 rung_left, rung_right, sibs16, nsibs,
                                 out16);
}

int mtl_reuse_proof_roots_batch(mtl_reuse_ctx *ctx,
                                const mtl_proof_desc_t *descs, size_t count,
                                int *results)
{
    int failures = 0;
    if (!ctx)
        return MTL_REUSE_ERR_ARGS;
    if (!descs) {
        if (count == 0)
            return 0;
        ctx->st.errors++;
        return MTL_REUSE_ERR_ARGS;
    }
    for (size_t i = 0; i < count; i++) {
        const mtl_proof_desc_t *d = &descs[i];
        int rc = reuse_proof_root_core(ctx, d->sid32, d->rand16, d->leaf,
                                       d->msg, d->msglen,
                                       d->rung_left, d->rung_right,
                                       d->sibs16, d->nsibs, d->out16);
        if (results)
            results[i] = rc;
        if (rc != MTL_REUSE_PROOF_OK)
            failures++;
    }
    return failures;
}
