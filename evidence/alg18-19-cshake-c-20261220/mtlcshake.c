/*
 * mtlcshake.c - diagnostic cSHAKE128 (SP 800-185) / Keccak-f[1600] helper.
 *
 * LOCAL DIAGNOSTIC ONLY. Not an upstream toolkit change and not shippable
 * production code unless merged and reviewed.
 *
 * Implements SP 800-185 cSHAKE128 with rate 168:
 *   - left_encode, encode_string, bytepad(x, 168)
 *   - Keccak-f[1600]
 *   - domain separation suffix 0x04 for cSHAKE, and the SP 800-185 rule that
 *     cSHAKE128(M, L, "", "") is SHAKE128(M, L) (suffix 0x1f, no bytepad).
 *
 * C ABI callable through Python ctypes. A global counter tracks Keccak-f
 * permutations so the Python wrapper can preserve the instrumented
 * keccak_f_calls counter across the primitive swap.
 */
#include <stdint.h>
#include <stddef.h>

#define RATE 168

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

static uint64_t keccak_f_calls_total = 0;
static uint64_t cshake128_calls_total = 0;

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

static inline void store64_le(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static void keccak_f(uint64_t a[25])
{
    uint64_t b[25];
    keccak_f_calls_total++;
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

static void sponge_init(sponge_t *sp)
{
    for (int i = 0; i < 25; i++)
        sp->state[i] = 0;
    sp->pos = 0;
}

static void sponge_xor_block(sponge_t *sp, const uint8_t *block)
{
    for (int i = 0; i < RATE / 8; i++)
        sp->state[i] ^= load64_le(block + 8 * i);
    keccak_f(sp->state);
}

static void sponge_absorb(sponge_t *sp, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        sp->buf[sp->pos++] = data[i];
        if (sp->pos == RATE) {
            sponge_xor_block(sp, sp->buf);
            sp->pos = 0;
        }
    }
}

static void sponge_absorb_zeros(sponge_t *sp, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        sp->buf[sp->pos++] = 0;
        if (sp->pos == RATE) {
            sponge_xor_block(sp, sp->buf);
            sp->pos = 0;
        }
    }
}

static void sponge_finalize(sponge_t *sp, uint8_t suffix)
{
    sp->buf[sp->pos++] = suffix;
    while (sp->pos < RATE)
        sp->buf[sp->pos++] = 0;
    sp->buf[RATE - 1] |= 0x80;
    sponge_xor_block(sp, sp->buf);
    sp->pos = 0;
}

static void sponge_squeeze(sponge_t *sp, uint8_t *out, size_t outlen)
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
            keccak_f(sp->state);
    }
}

/* left_encode(x): minimal big-endian byte representation prefixed by length. */
static size_t left_encode_bytes(uint64_t x, uint8_t *out)
{
    uint8_t tmp[8];
    size_t n = 1;
    for (int i = 0; i < 8; i++)
        tmp[i] = (uint8_t)(x >> (8 * i));
    int top = 7;
    while (top > 0 && tmp[top] == 0)
        top--;
    n = (size_t)top + 1;
    out[0] = (uint8_t)n;
    for (size_t i = 0; i < n; i++)
        out[1 + i] = tmp[top - (int)i];
    return n + 1;
}

static size_t sponge_encode_string(sponge_t *sp, const uint8_t *s, size_t slen)
{
    uint8_t le[9];
    size_t le_len = left_encode_bytes((uint64_t)slen * 8ULL, le);
    sponge_absorb(sp, le, le_len);
    if (slen)
        sponge_absorb(sp, s, slen);
    return le_len + slen;
}

void mtl_cshake128(const uint8_t *data, size_t data_len,
                   const uint8_t *n, size_t n_len,
                   const uint8_t *s, size_t s_len,
                   size_t outlen, uint8_t *out)
{
    sponge_t sp;
    sponge_init(&sp);
    cshake128_calls_total++;

    if (n_len == 0 && s_len == 0) {
        /* SP 800-185: cSHAKE128(M, L, "", "") == SHAKE128(M, L). */
        if (data_len)
            sponge_absorb(&sp, data, data_len);
        sponge_finalize(&sp, 0x1f);
        sponge_squeeze(&sp, out, outlen);
        return;
    }

    uint8_t le_w[9];
    size_t le_w_len = left_encode_bytes(RATE, le_w);
    sponge_absorb(&sp, le_w, le_w_len);
    size_t prefix_len = le_w_len;
    prefix_len += sponge_encode_string(&sp, n, n_len);
    prefix_len += sponge_encode_string(&sp, s, s_len);
    size_t pad = (RATE - (prefix_len % RATE)) % RATE;
    if (pad)
        sponge_absorb_zeros(&sp, pad);
    if (data_len)
        sponge_absorb(&sp, data, data_len);
    sponge_finalize(&sp, 0x04);
    sponge_squeeze(&sp, out, outlen);
}

uint64_t mtl_keccak_f_count(void)
{
    return keccak_f_calls_total;
}

uint64_t mtl_cshake128_count(void)
{
    return cshake128_calls_total;
}

void mtl_counters_reset(void)
{
    keccak_f_calls_total = 0;
    cshake128_calls_total = 0;
}
