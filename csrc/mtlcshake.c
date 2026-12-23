/*
 * mtlcshake.c - optional native cSHAKE128 (SP 800-185) / Keccak-f[1600] helper.
 *
 * Loaded by mldsa44.py when Assay or Chain-ganger runs with
 * --hash-backend native (or auto when the shared library is built). The
 * pure-Python cSHAKE128 path in mldsa44.py remains the default reference.
 *
 * Implements SP 800-185 cSHAKE128 with rate 168:
 *   - left_encode, encode_string, bytepad(x, 168)
 *   - Keccak-f[1600]
 *   - domain separation suffix 0x04 for cSHAKE, and the SP 800-185 rule that
 *     cSHAKE128(M, L, "", "") is SHAKE128(M, L) (suffix 0x1f, no bytepad).
 *
 * Thread safety:
 *   - Every sponge is a per-call stack object; there is no shared mutable
 *     sponge state.
 *   - Per-call permutation and call counts are returned in an mtl_counts_t
 *     struct owned by the caller (stack/thread local). No global mutable
 *     counter is read to derive them.
 *   - Optional aggregate counters use C11 atomics (relaxed fetch_add) and can
 *     be compiled out with -DMTL_DISABLE_COUNTERS. With instrumentation
 *     disabled the aggregate accessors return 0 and reset is a no-op; per-call
 *     mtl_counts_t results remain exact.
 *
 * Prefix-state cache:
 *   For the constant MTL customization strings s = "MTLLEAF" and s = "MTLINT"
 *   (n empty, bytepad(encode_string(n) || encode_string(s), 168) is exactly one
 *   168-byte rate block), the Keccak sponge state immediately after absorbing
 *   that bytepad block and applying the block permutation (pos == 0) is
 *   precomputed once at library load (2 keccak_f permutations total, reported
 *   by mtl_prefix_setup_keccak_f()). Each prefix call clones the immutable
 *   25-word state, absorbs the message, applies the 0x04 suffix and pad10*1
 *   finalization, and squeezes output. This is identical to the generic path,
 *   which after the same prefix absorption holds the same state with pos == 0.
 *   Saves 1 keccak_f permutation per call (the prefix block permutation); the
 *   data-finalization permutation(s) remain.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define RATE 168

#ifndef MTL_DISABLE_COUNTERS
#include <stdatomic.h>
static _Atomic uint64_t g_keccak_f_calls = 0;
static _Atomic uint64_t g_cshake128_calls = 0;
#define KF_GLOBAL_INC() \
    atomic_fetch_add_explicit(&g_keccak_f_calls, 1, memory_order_relaxed)
#define CS_GLOBAL_INC() \
    atomic_fetch_add_explicit(&g_cshake128_calls, 1, memory_order_relaxed)
#define CS_GLOBAL_ADD(n) \
    atomic_fetch_add_explicit(&g_cshake128_calls, (uint64_t)(n), memory_order_relaxed)
#else
#define KF_GLOBAL_INC() ((void)0)
#define CS_GLOBAL_INC() ((void)0)
#define CS_GLOBAL_ADD(n) ((void)0)
#endif

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

/* ROT[x][y], matching the toolkit's ROT table. */
static const unsigned ROT[5][5] = {
    {0, 36, 3, 41, 18},
    {1, 44, 10, 45, 2},
    {62, 6, 43, 15, 61},
    {28, 55, 25, 21, 56},
    {27, 20, 39, 8, 14}
};

typedef struct {
    uint64_t keccak_f;
    uint64_t cshake128;
} mtl_counts_t;

static inline uint64_t rol64(uint64_t x, unsigned n)
{
    return n ? ((x << n) | (x >> (64 - n))) : x;
}

static inline uint64_t load64_le(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static void keccak_f(uint64_t a[25], uint64_t *kf_count)
{
    uint64_t b[25];
    if (kf_count)
        (*kf_count)++;
    KF_GLOBAL_INC();
    for (int rnd = 0; rnd < 24; rnd++) {
        uint64_t c[5], d[5];
        for (int x = 0; x < 5; x++)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; x++)
            d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++)
                a[x + 5 * y] ^= d[x];
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                int nx = y;
                int ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = rol64(a[x + 5 * y], ROT[x][y]);
            }
        }
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                a[x + 5 * y] = b[x + 5 * y] ^
                    ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= RC[rnd];
    }
}

typedef struct {
    uint64_t state[25];
    uint8_t buf[RATE];
    size_t pos;
} sponge_t;

/* Immutable state after the bytepad prefix block(s); pos is always 0. */
typedef struct {
    uint64_t state[25];
} prefix_state_t;

static prefix_state_t g_prefix_leaf;
static prefix_state_t g_prefix_int;
static uint64_t g_prefix_setup_keccak_f = 0;

static void sponge_init(sponge_t *sp)
{
    for (int i = 0; i < 25; i++)
        sp->state[i] = 0;
    sp->pos = 0;
}

static void sponge_xor_block(sponge_t *sp, const uint8_t *block, uint64_t *kf)
{
    for (int i = 0; i < RATE / 8; i++)
        sp->state[i] ^= load64_le(block + 8 * i);
    keccak_f(sp->state, kf);
}

static void sponge_absorb(sponge_t *sp, const uint8_t *data, size_t len,
                          uint64_t *kf)
{
    for (size_t i = 0; i < len; i++) {
        sp->buf[sp->pos++] = data[i];
        if (sp->pos == RATE) {
            sponge_xor_block(sp, sp->buf, kf);
            sp->pos = 0;
        }
    }
}

static void sponge_absorb_zeros(sponge_t *sp, size_t len, uint64_t *kf)
{
    for (size_t i = 0; i < len; i++) {
        sp->buf[sp->pos++] = 0;
        if (sp->pos == RATE) {
            sponge_xor_block(sp, sp->buf, kf);
            sp->pos = 0;
        }
    }
}

static void sponge_finalize(sponge_t *sp, uint8_t suffix, uint64_t *kf)
{
    sp->buf[sp->pos++] = suffix;
    while (sp->pos < RATE)
        sp->buf[sp->pos++] = 0;
    sp->buf[RATE - 1] |= 0x80;
    sponge_xor_block(sp, sp->buf, kf);
    sp->pos = 0;
}

static void sponge_squeeze(sponge_t *sp, uint8_t *out, size_t outlen,
                           uint64_t *kf)
{
    size_t produced = 0;
    while (produced < outlen) {
        size_t chunk = outlen - produced;
        if (chunk > RATE)
            chunk = RATE;
        for (size_t i = 0; i < chunk; i++)
            out[produced + i] = (uint8_t)(sp->state[i >> 3] >> (8 * (i & 7)));
        produced += chunk;
        if (produced < outlen)
            keccak_f(sp->state, kf);
    }
}

/* left_encode(x): minimal big-endian byte representation prefixed by length. */
static size_t left_encode_bytes(uint64_t x, uint8_t *out)
{
    uint8_t tmp[8];
    for (int i = 0; i < 8; i++)
        tmp[i] = (uint8_t)(x >> (8 * i));
    int top = 7;
    while (top > 0 && tmp[top] == 0)
        top--;
    size_t n = (size_t)top + 1;
    out[0] = (uint8_t)n;
    for (size_t i = 0; i < n; i++)
        out[1 + i] = tmp[top - (int)i];
    return n + 1;
}

static size_t sponge_encode_string(sponge_t *sp, const uint8_t *s,
                                   size_t slen, uint64_t *kf)
{
    uint8_t le[9];
    size_t le_len = left_encode_bytes((uint64_t)slen * 8ULL, le);
    sponge_absorb(sp, le, le_len, kf);
    if (slen)
        sponge_absorb(sp, s, slen, kf);
    return le_len + slen;
}

/* Absorb bytepad(encode_string(n) || encode_string(s), RATE) into sp. */
static void sponge_absorb_custom_prefix(sponge_t *sp,
                                        const uint8_t *n, size_t n_len,
                                        const uint8_t *s, size_t s_len,
                                        uint64_t *kf)
{
    uint8_t le_w[9];
    size_t le_w_len = left_encode_bytes(RATE, le_w);
    sponge_absorb(sp, le_w, le_w_len, kf);
    size_t prefix_len = le_w_len;
    prefix_len += sponge_encode_string(sp, n, n_len, kf);
    prefix_len += sponge_encode_string(sp, s, s_len, kf);
    size_t pad = (RATE - (prefix_len % RATE)) % RATE;
    if (pad)
        sponge_absorb_zeros(sp, pad, kf);
}

static void prefix_state_build(prefix_state_t *ps,
                               const uint8_t *n, size_t n_len,
                               const uint8_t *s, size_t s_len,
                               uint64_t *kf)
{
    sponge_t sp;
    sponge_init(&sp);
    sponge_absorb_custom_prefix(&sp, n, n_len, s, s_len, kf);
    /* bytepad output is a multiple of RATE, so every absorbed block has
     * triggered its permutation and the sponge is at pos == 0. */
    memcpy(ps->state, sp.state, sizeof(ps->state));
}

/* Library load: precompute the two MTL prefix states once, single-threaded
 * before any exported function can be called. They are read-only afterward. */
__attribute__((constructor))
static void mtl_prefixes_init(void)
{
    uint64_t setup = 0;
    prefix_state_build(&g_prefix_leaf, NULL, 0,
                       (const uint8_t *)"MTLLEAF", sizeof("MTLLEAF") - 1, &setup);
    prefix_state_build(&g_prefix_int, NULL, 0,
                       (const uint8_t *)"MTLINT", sizeof("MTLINT") - 1, &setup);
    g_prefix_setup_keccak_f = setup;
}

static void cshake128_impl(const uint8_t *data, size_t data_len,
                           const uint8_t *n, size_t n_len,
                           const uint8_t *s, size_t s_len,
                           size_t outlen, uint8_t *out,
                           mtl_counts_t *counts)
{
    sponge_t sp;
    uint64_t kf = 0;
    sponge_init(&sp);

    if (n_len == 0 && s_len == 0) {
        /* SP 800-185: cSHAKE128(M, L, "", "") == SHAKE128(M, L). */
        if (data_len)
            sponge_absorb(&sp, data, data_len, &kf);
        sponge_finalize(&sp, 0x1f, &kf);
        sponge_squeeze(&sp, out, outlen, &kf);
    } else {
        sponge_absorb_custom_prefix(&sp, n, n_len, s, s_len, &kf);
        if (data_len)
            sponge_absorb(&sp, data, data_len, &kf);
        sponge_finalize(&sp, 0x04, &kf);
        sponge_squeeze(&sp, out, outlen, &kf);
    }
    if (counts) {
        counts->keccak_f = kf;
        counts->cshake128 = 1;
    }
}

static void cshake128_prefix_impl(const prefix_state_t *ps,
                                  const uint8_t *data, size_t data_len,
                                  size_t outlen, uint8_t *out,
                                  mtl_counts_t *counts)
{
    sponge_t sp;
    uint64_t kf = 0;
    sponge_init(&sp);
    memcpy(sp.state, ps->state, sizeof(sp.state));
    sp.pos = 0;
    if (data_len)
        sponge_absorb(&sp, data, data_len, &kf);
    sponge_finalize(&sp, 0x04, &kf);
    sponge_squeeze(&sp, out, outlen, &kf);
    if (counts) {
        counts->keccak_f = kf;
        counts->cshake128 = 1;
    }
}

void mtl_cshake128_counted(const uint8_t *data, size_t data_len,
                           const uint8_t *n, size_t n_len,
                           const uint8_t *s, size_t s_len,
                           size_t outlen, uint8_t *out,
                           mtl_counts_t *counts)
{
    CS_GLOBAL_INC();
    cshake128_impl(data, data_len, n, n_len, s, s_len, outlen, out, counts);
}

void mtl_cshake128(const uint8_t *data, size_t data_len,
                   const uint8_t *n, size_t n_len,
                   const uint8_t *s, size_t s_len,
                   size_t outlen, uint8_t *out)
{
    mtl_cshake128_counted(data, data_len, n, n_len, s, s_len, outlen, out,
                          NULL);
}

void mtl_cshake128_mtlleaf_counted(const uint8_t *data, size_t data_len,
                                   size_t outlen, uint8_t *out,
                                   mtl_counts_t *counts)
{
    CS_GLOBAL_INC();
    cshake128_prefix_impl(&g_prefix_leaf, data, data_len, outlen, out, counts);
}

void mtl_cshake128_mtlleaf(const uint8_t *data, size_t data_len,
                           size_t outlen, uint8_t *out)
{
    mtl_cshake128_mtlleaf_counted(data, data_len, outlen, out, NULL);
}

void mtl_cshake128_mtlint_counted(const uint8_t *data, size_t data_len,
                                  size_t outlen, uint8_t *out,
                                  mtl_counts_t *counts)
{
    CS_GLOBAL_INC();
    cshake128_prefix_impl(&g_prefix_int, data, data_len, outlen, out, counts);
}

void mtl_cshake128_mtlint(const uint8_t *data, size_t data_len,
                          size_t outlen, uint8_t *out)
{
    mtl_cshake128_mtlint_counted(data, data_len, outlen, out, NULL);
}

/* ------------------------------------------------------------------ *
 * Whole-proof Merkle root (MTL draft 07, algorithms 19)
 *
 * Reproduces mldsa44.py _proof_root_impl in one C call:
 *   leaf = cSHAKE128(sid || rand || be64(leaf) || 0x00 || msg,
 *                    16, s="MTLLEAF")
 *   for k = 1..nsibs:
 *       compute (li, ri, mid) from leaf/rung_left/offset exactly as Python
 *       data = sid || be64(li) || be64(ri) || (h||sib if leaf < mid else sib||h)
 *       h = cSHAKE128(data, 16, s="MTLINT")
 *   final (li, ri) must equal (rung_left, rung_right).
 *
 * Return codes:
 *   0  success, out16 holds the rung root
 *  -1  invalid argument (NULL pointer, missing msg/sibs storage)
 *  -2  leaf is outside [rung_left, rung_right]
 *  -3  nsibs > 64
 *  -4  final (li, ri) != (rung_left, rung_right)
 * Only 0 is success; any negative value corresponds to Python returning None.
 * ------------------------------------------------------------------ */

#define MTL_PROOF_MAX_SIBS 64

#define MTL_PROOF_OK 0
#define MTL_PROOF_ERR_ARGS -1
#define MTL_PROOF_ERR_RANGE -2
#define MTL_PROOF_ERR_SIBS -3
#define MTL_PROOF_ERR_RUNG -4
#define MTL_TREE_ERR_RANGE_U64 -5

typedef struct mtl_proof_desc {
    const uint8_t *sid32;     /* 32-byte SID */
    const uint8_t *rand16;    /* 16-byte randomizer */
    const uint8_t *msg;       /* signed RRset message */
    size_t msglen;
    const uint8_t *sibs16;    /* nsibs * 16 sibling hash bytes */
    size_t nsibs;
    uint64_t leaf;
    uint64_t rung_left;
    uint64_t rung_right;
    uint8_t *out16;           /* 16-byte root output on success */
} mtl_proof_desc_t;

static void proof_store64_le(uint8_t *out, uint64_t v)
{
    for (unsigned i = 0; i < 8; i++)
        out[i] = (uint8_t)(v >> (8 * i));
}

static void proof_store64_be(uint8_t *out, uint64_t v)
{
    for (unsigned i = 0; i < 8; i++)
        out[i] = (uint8_t)(v >> (56 - 8 * i));
}

/* Numeric value whose little-endian byte image equals be64(v). */
static inline uint64_t proof_bswap64(uint64_t v)
{
    return ((v & 0x00000000000000FFULL) << 56) |
           ((v & 0x000000000000FF00ULL) << 40) |
           ((v & 0x0000000000FF0000ULL) << 24) |
           ((v & 0x00000000FF000000ULL) << 8) |
           ((v & 0x000000FF00000000ULL) >> 8) |
           ((v & 0x0000FF0000000000ULL) >> 24) |
           ((v & 0x00FF000000000000ULL) >> 40) |
           ((v & 0xFF00000000000000ULL) >> 56);
}

/* memcpy-based sponge absorb; identical result to sponge_absorb. */
static void sponge_absorb_fast(sponge_t *sp, const uint8_t *data, size_t len,
                               uint64_t *kf)
{
    while (len > 0) {
        size_t space = RATE - sp->pos;
        size_t take = len < space ? len : space;
        memcpy(sp->buf + sp->pos, data, take);
        sp->pos += take;
        data += take;
        len -= take;
        if (sp->pos == RATE) {
            sponge_xor_block(sp, sp->buf, kf);
            sp->pos = 0;
        }
    }
}

/* Block-buffered finalization; identical result to sponge_finalize. */
static void sponge_finalize_fast(sponge_t *sp, uint8_t suffix, uint64_t *kf)
{
    size_t pos = sp->pos;
    sp->buf[pos++] = suffix;
    if (pos < RATE)
        memset(sp->buf + pos, 0, RATE - pos);
    sp->buf[RATE - 1] |= 0x80;
    sponge_xor_block(sp, sp->buf, kf);
    sp->pos = 0;
}

static void proof_leaf_hash(const uint8_t *sid32, const uint8_t *rand16,
                            uint64_t leaf, const uint8_t *msg, size_t msglen,
                            uint8_t out16[16], uint64_t *kf)
{
    sponge_t sp;
    uint8_t tail[9];
    memcpy(sp.state, g_prefix_leaf.state, sizeof(sp.state));
    sp.pos = 0;
    sponge_absorb_fast(&sp, sid32, 32, kf);
    sponge_absorb_fast(&sp, rand16, 16, kf);
    proof_store64_be(tail, leaf);
    tail[8] = 0x00;
    sponge_absorb_fast(&sp, tail, sizeof(tail), kf);
    if (msglen)
        sponge_absorb_fast(&sp, msg, msglen, kf);
    sponge_finalize_fast(&sp, 0x04, kf);
    proof_store64_le(out16, sp.state[0]);
    proof_store64_le(out16 + 8, sp.state[1]);
}

/* Fixed 80-byte interior-node data (sid || be64(li) || be64(ri) || 32 bytes).
 * All bytes stay within one rate block after the precomputed MTLINT prefix,
 * so write the block words and pad directly into the cloned state. */
static void proof_int_hash(const uint8_t *sid32, uint64_t li, uint64_t ri,
                           const uint8_t *first16, const uint8_t *second16,
                           uint8_t out16[16], uint64_t *kf)
{
    uint64_t st[25];
    memcpy(st, g_prefix_int.state, sizeof(st));
    for (int i = 0; i < 4; i++)
        st[i] ^= load64_le(sid32 + 8 * i);
    st[4] ^= proof_bswap64(li);
    st[5] ^= proof_bswap64(ri);
    st[6] ^= load64_le(first16);
    st[7] ^= load64_le(first16 + 8);
    st[8] ^= load64_le(second16);
    st[9] ^= load64_le(second16 + 8);
    st[10] ^= 0x04ULL;                 /* 0x04 suffix at byte 80 */
    st[20] ^= 0x8000000000000000ULL;   /* 0x80 pad bit at byte 167 */
    keccak_f(st, kf);
    proof_store64_le(out16, st[0]);
    proof_store64_le(out16 + 8, st[1]);
}

static int proof_root_core(const uint8_t *sid32, const uint8_t *rand16,
                           uint64_t leaf, const uint8_t *msg, size_t msglen,
                           uint64_t rung_left, uint64_t rung_right,
                           const uint8_t *sibs16, size_t nsibs,
                           uint8_t *out16, mtl_counts_t *counts)
{
    uint64_t kf = 0;
    uint64_t calls = 0;
    if (counts) {
        counts->keccak_f = 0;
        counts->cshake128 = 0;
    }
    if (!sid32 || !rand16 || !out16)
        return MTL_PROOF_ERR_ARGS;
    if (msglen && !msg)
        return MTL_PROOF_ERR_ARGS;
    if (nsibs > MTL_PROOF_MAX_SIBS)
        return MTL_PROOF_ERR_SIBS;
    if (nsibs && !sibs16)
        return MTL_PROOF_ERR_ARGS;
    if (rung_left > rung_right || leaf < rung_left || leaf > rung_right)
        return MTL_PROOF_ERR_RANGE;

    uint8_t h[16];
    uint8_t next[16];
    proof_leaf_hash(sid32, rand16, leaf, msg, msglen, h, &kf);
    calls = 1;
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
        if (leaf < mid)
            proof_int_hash(sid32, li, ri, h, sib, next, &kf);
        else
            proof_int_hash(sid32, li, ri, sib, h, next, &kf);
        memcpy(h, next, 16);
        calls++;
    }
    CS_GLOBAL_ADD(calls);
    if (counts) {
        counts->keccak_f = kf;
        counts->cshake128 = calls;
    }
    if (li != rung_left || ri != rung_right)
        return MTL_PROOF_ERR_RUNG;
    memcpy(out16, h, 16);
    return MTL_PROOF_OK;
}

int mtl_proof_root(const uint8_t *sid32, const uint8_t *rand16, uint64_t leaf,
                   const uint8_t *msg, size_t msglen,
                   uint64_t rung_left, uint64_t rung_right,
                   const uint8_t *sibs16, size_t nsibs, uint8_t *out16)
{
    return proof_root_core(sid32, rand16, leaf, msg, msglen,
                           rung_left, rung_right, sibs16, nsibs, out16, NULL);
}

int mtl_proof_root_counted(const uint8_t *sid32, const uint8_t *rand16,
                           uint64_t leaf, const uint8_t *msg, size_t msglen,
                           uint64_t rung_left, uint64_t rung_right,
                           const uint8_t *sibs16, size_t nsibs,
                           uint8_t *out16, mtl_counts_t *counts)
{
    return proof_root_core(sid32, rand16, leaf, msg, msglen,
                           rung_left, rung_right, sibs16, nsibs, out16, counts);
}

/* ------------------------------------------------------------------ *
 * B3 Priority 2: packed power-of-two node table builder and 2-way
 * multi-buffer MTLINT experiment.
 *
 * Table layout matches Mint.full_mtl_signatures_packed:
 *   heap positions 1..2n-1, node i at offset (i-1)*16,
 *   leaves at heap positions n..2n-1 (offset (n+j-1)*16 for leaf j),
 *   internal node hp has children 2*hp (offset (2*hp-1)*16) and
 *   2*hp+1 (offset 2*hp*16).  The MTLINT input for node hp is
 *   sid || be64(l2) || be64(r2) || left16 || right16 where l2/r2 are the
 *   absolute leaf indexes covered by that node (rung_left included).
 * ------------------------------------------------------------------ */

static void proof_mtlint_state80(const uint8_t *in80, uint64_t st[25])
{
    memcpy(st, g_prefix_int.state, sizeof(uint64_t) * 25);
    for (int w = 0; w < 10; w++)
        st[w] ^= load64_le(in80 + 8 * w);
    st[10] ^= 0x04ULL;                 /* 0x04 suffix at byte 80 */
    st[20] ^= 0x8000000000000000ULL;   /* 0x80 pad bit at byte 167 */
}

int mtl_tree_build_pow2_at_counted(const uint8_t *sid32, uint64_t rung_left,
                                   const uint8_t *leaf16_hashes, size_t nleaves,
                                   uint8_t *table_out, mtl_counts_t *counts)
{
    uint64_t kf = 0;
    if (counts) {
        counts->keccak_f = 0;
        counts->cshake128 = 0;
    }
    if (!sid32 || !leaf16_hashes || !table_out)
        return MTL_PROOF_ERR_ARGS;
    if (nleaves == 0 || (nleaves & (nleaves - 1)) != 0)
        return -2;
    if (nleaves > (SIZE_MAX / 32))
        return -3;
    if (rung_left > UINT64_MAX - (uint64_t)(nleaves - 1))
        return MTL_TREE_ERR_RANGE_U64;
    for (size_t j = 0; j < nleaves; j++)
        memcpy(table_out + (nleaves + j - 1) * 16,
               leaf16_hashes + 16 * j, 16);
    for (size_t hp = nleaves - 1; hp >= 1; hp--) {
        unsigned t = 0;
        size_t x = hp;
        while (x > 1) {
            x >>= 1;
            t++;
        }
        size_t span = nleaves >> t;
        size_t j = hp - ((size_t)1 << t);
        uint64_t l2 = rung_left + (uint64_t)j * (uint64_t)span;
        uint64_t r2 = l2 + (uint64_t)span - 1;
        const uint8_t *left = table_out + (2 * hp - 1) * 16;
        const uint8_t *right = table_out + (2 * hp) * 16;
        proof_int_hash(sid32, l2, r2, left, right,
                       table_out + (hp - 1) * 16, &kf);
    }
    if (nleaves > 1)
        CS_GLOBAL_ADD(nleaves - 1);
    if (counts) {
        counts->keccak_f = kf;
        counts->cshake128 = (nleaves > 1) ? (uint64_t)(nleaves - 1) : 0;
    }
    return MTL_PROOF_OK;
}

int mtl_tree_build_pow2_counted(const uint8_t *sid32,
                                const uint8_t *leaf16_hashes, size_t nleaves,
                                uint8_t *table_out, mtl_counts_t *counts)
{
    return mtl_tree_build_pow2_at_counted(sid32, 0, leaf16_hashes, nleaves,
                                          table_out, counts);
}

int mtl_tree_build_pow2_at(const uint8_t *sid32, uint64_t rung_left,
                           const uint8_t *leaf16_hashes, size_t nleaves,
                           uint8_t *table_out)
{
    return mtl_tree_build_pow2_at_counted(sid32, rung_left, leaf16_hashes,
                                          nleaves, table_out, NULL);
}

int mtl_tree_build_pow2(const uint8_t *sid32, const uint8_t *leaf16_hashes,
                        size_t nleaves, uint8_t *table_out)
{
    return mtl_tree_build_pow2_counted(sid32, leaf16_hashes, nleaves,
                                       table_out, NULL);
}

/* Two independent Keccak-f[1600] permutations interleaved round by round
 * (two-accumulator scalar multi-buffer experiment).  Arithmetic identical
 * to two calls of keccak_f. */
static void keccak_f_pair(uint64_t a[25], uint64_t b[25],
                          uint64_t *kf_count)
{
    uint64_t ta[25], tb[25];
    if (kf_count)
        *kf_count += 2;
    KF_GLOBAL_INC();
    KF_GLOBAL_INC();
    for (int rnd = 0; rnd < 24; rnd++) {
        uint64_t ca[5], da[5], cb[5], db[5];
        for (int x = 0; x < 5; x++) {
            ca[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            cb[x] = b[x] ^ b[x + 5] ^ b[x + 10] ^ b[x + 15] ^ b[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            da[x] = ca[(x + 4) % 5] ^ rol64(ca[(x + 1) % 5], 1);
            db[x] = cb[(x + 4) % 5] ^ rol64(cb[(x + 1) % 5], 1);
        }
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                a[x + 5 * y] ^= da[x];
                b[x + 5 * y] ^= db[x];
            }
        }
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                int nx = y;
                int ny = (2 * x + 3 * y) % 5;
                ta[nx + 5 * ny] = rol64(a[x + 5 * y], ROT[x][y]);
                tb[nx + 5 * ny] = rol64(b[x + 5 * y], ROT[x][y]);
            }
        }
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                a[x + 5 * y] = ta[x + 5 * y] ^
                    ((~ta[(x + 1) % 5 + 5 * y]) & ta[(x + 2) % 5 + 5 * y]);
                b[x + 5 * y] = tb[x + 5 * y] ^
                    ((~tb[(x + 1) % 5 + 5 * y]) & tb[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= RC[rnd];
        b[0] ^= RC[rnd];
    }
}

void mtl_cshake128_mtlint_pair_counted(const uint8_t *in0, const uint8_t *in1,
                                       uint8_t *out0, uint8_t *out1,
                                       mtl_counts_t *counts)
{
    uint64_t kf = 0;
    if (counts) {
        counts->keccak_f = 0;
        counts->cshake128 = 0;
    }
    if (!in0 || !in1 || !out0 || !out1)
        return;
    uint64_t a[25], b[25];
    proof_mtlint_state80(in0, a);
    proof_mtlint_state80(in1, b);
    keccak_f_pair(a, b, &kf);
    proof_store64_le(out0, a[0]);
    proof_store64_le(out0 + 8, a[1]);
    proof_store64_le(out1, b[0]);
    proof_store64_le(out1 + 8, b[1]);
    CS_GLOBAL_ADD(2);
    if (counts) {
        counts->keccak_f = kf;
        counts->cshake128 = 2;
    }
}

void mtl_cshake128_mtlint_pair(const uint8_t *in0, const uint8_t *in1,
                               uint8_t *out0, uint8_t *out1)
{
    mtl_cshake128_mtlint_pair_counted(in0, in1, out0, out1, NULL);
}

int mtl_proof_roots_batch_counted(const mtl_proof_desc_t *descs, size_t count,
                                  int *results, mtl_counts_t *counts);

int mtl_proof_roots_batch(const mtl_proof_desc_t *descs, size_t count,
                          int *results)
{
    return mtl_proof_roots_batch_counted(descs, count, results, NULL);
}

int mtl_proof_roots_batch_counted(const mtl_proof_desc_t *descs, size_t count,
                                  int *results, mtl_counts_t *counts)
{
    if (counts) {
        counts->keccak_f = 0;
        counts->cshake128 = 0;
    }
    if (!descs) {
        if (count == 0)
            return 0;
        return MTL_PROOF_ERR_ARGS;
    }
    uint64_t total_kf = 0;
    uint64_t total_calls = 0;
    int failures = 0;
    for (size_t i = 0; i < count; i++) {
        const mtl_proof_desc_t *d = &descs[i];
        mtl_counts_t c;
        int rc = proof_root_core(d->sid32, d->rand16, d->leaf,
                                 d->msg, d->msglen,
                                 d->rung_left, d->rung_right,
                                 d->sibs16, d->nsibs, d->out16, &c);
        if (results)
            results[i] = rc;
        total_kf += c.keccak_f;
        total_calls += c.cshake128;
        if (rc != MTL_PROOF_OK)
            failures++;
    }
    if (counts) {
        counts->keccak_f = total_kf;
        counts->cshake128 = total_calls;
    }
    return failures;
}

uint64_t mtl_keccak_f_count(void)
{
#ifndef MTL_DISABLE_COUNTERS
    return atomic_load_explicit(&g_keccak_f_calls, memory_order_relaxed);
#else
    return 0;
#endif
}

uint64_t mtl_cshake128_count(void)
{
#ifndef MTL_DISABLE_COUNTERS
    return atomic_load_explicit(&g_cshake128_calls, memory_order_relaxed);
#else
    return 0;
#endif
}

uint64_t mtl_prefix_setup_keccak_f(void)
{
    return g_prefix_setup_keccak_f;
}

int mtl_instrumentation_enabled(void)
{
#ifndef MTL_DISABLE_COUNTERS
    return 1;
#else
    return 0;
#endif
}

void mtl_counters_reset(void)
{
#ifndef MTL_DISABLE_COUNTERS
    atomic_store_explicit(&g_keccak_f_calls, 0, memory_order_relaxed);
    atomic_store_explicit(&g_cshake128_calls, 0, memory_order_relaxed);
#endif
}
