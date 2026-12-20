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
#else
#define KF_GLOBAL_INC() ((void)0)
#define CS_GLOBAL_INC() ((void)0)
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
