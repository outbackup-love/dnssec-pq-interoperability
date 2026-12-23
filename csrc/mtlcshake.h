/*
 * mtlcshake.h - native cSHAKE128 and whole-proof MTL root helpers.
 *
 * Build: cc -O2 -shared -fPIC -o libmtlcshake.so csrc/mtlcshake.c
 * Load from Python with ctypes; the existing mtl_cshake128* symbols are
 * unchanged, and mtl_proof_root* reproduce mldsa44.py _proof_root_impl.
 */
#ifndef MTL_CSHAKE_H
#define MTL_CSHAKE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t keccak_f;
    uint64_t cshake128;
} mtl_counts_t;

/* --- Existing per-call cSHAKE128 API (unchanged) --- */
void mtl_cshake128_counted(const uint8_t *data, size_t data_len,
                           const uint8_t *n, size_t n_len,
                           const uint8_t *s, size_t s_len,
                           size_t outlen, uint8_t *out,
                           mtl_counts_t *counts);
void mtl_cshake128(const uint8_t *data, size_t data_len,
                   const uint8_t *n, size_t n_len,
                   const uint8_t *s, size_t s_len,
                   size_t outlen, uint8_t *out);
void mtl_cshake128_mtlleaf_counted(const uint8_t *data, size_t data_len,
                                   size_t outlen, uint8_t *out,
                                   mtl_counts_t *counts);
void mtl_cshake128_mtlleaf(const uint8_t *data, size_t data_len,
                           size_t outlen, uint8_t *out);
void mtl_cshake128_mtlint_counted(const uint8_t *data, size_t data_len,
                                  size_t outlen, uint8_t *out,
                                  mtl_counts_t *counts);
void mtl_cshake128_mtlint(const uint8_t *data, size_t data_len,
                          size_t outlen, uint8_t *out);
uint64_t mtl_keccak_f_count(void);
uint64_t mtl_cshake128_count(void);
uint64_t mtl_prefix_setup_keccak_f(void);
int mtl_instrumentation_enabled(void);
void mtl_counters_reset(void);

/* --- Whole-proof Merkle root (MTL draft 07) ---
 *
 * Semantics match mldsa44.py _proof_root_impl(parsed, msg, rung_left,
 * rung_right). Returns 0 on success and writes 16 root bytes to out16.
 * Negative returns all mean the Python function would return None:
 *   -1 invalid argument, -2 leaf outside rung, -3 nsibs > 64,
 *   -4 final (li, ri) != (rung_left, rung_right).
 */
int mtl_proof_root(const uint8_t *sid32, const uint8_t *rand16, uint64_t leaf,
                   const uint8_t *msg, size_t msglen,
                   uint64_t rung_left, uint64_t rung_right,
                   const uint8_t *sibs16, size_t nsibs, uint8_t *out16);

int mtl_proof_root_counted(const uint8_t *sid32, const uint8_t *rand16,
                           uint64_t leaf, const uint8_t *msg, size_t msglen,
                           uint64_t rung_left, uint64_t rung_right,
                           const uint8_t *sibs16, size_t nsibs,
                           uint8_t *out16, mtl_counts_t *counts);

/* Batch descriptor; 80 bytes on LP64 with 8-byte alignment of all fields. */
typedef struct mtl_proof_desc {
    const uint8_t *sid32;
    const uint8_t *rand16;
    const uint8_t *msg;
    size_t msglen;
    const uint8_t *sibs16;
    size_t nsibs;
    uint64_t leaf;
    uint64_t rung_left;
    uint64_t rung_right;
    uint8_t *out16;
} mtl_proof_desc_t;

/* Returns 0 when all descriptors succeed, otherwise the number of failed
 * descriptors. results[i] (optional) receives per-item return code.
 * counts (optional) aggregates cSHAKE calls and keccak_f permutations. */
int mtl_proof_roots_batch(const mtl_proof_desc_t *descs, size_t count,
                          int *results);
int mtl_proof_roots_batch_counted(const mtl_proof_desc_t *descs, size_t count,
                                  int *results, mtl_counts_t *counts);

/* --- Packed power-of-two node table (B3 P2) ---
 * Builds the complete packed Merkle table for a power-of-two rung from
 * already computed 16-byte leaf hashes.  Heap positions 1..2n-1, node i at
 * offset (i-1)*16, leaves at heap n..2n-1.  Internal MTLINT input is
 * sid || be64(l) || be64(r) || left16 || right16 with absolute leaf indexes
 * (rung_left + offset).  Returns 0 on success; negative on bad arguments
 * (-1), non-power-of-two/zero nleaves (-2), size overflow (-3), or uint64
 * leaf-range overflow (MTL_TREE_ERR_RANGE_U64 = -5 when
 * rung_left > UINT64_MAX - (nleaves - 1)).
 * counts receives nleaves-1 cSHAKE/keccak_f calls (0 when nleaves==1). */
#define MTL_TREE_ERR_RANGE_U64 (-5)
int mtl_tree_build_pow2_at_counted(const uint8_t *sid32, uint64_t rung_left,
                                   const uint8_t *leaf16_hashes, size_t nleaves,
                                   uint8_t *table_out, mtl_counts_t *counts);
int mtl_tree_build_pow2_counted(const uint8_t *sid32,
                                const uint8_t *leaf16_hashes, size_t nleaves,
                                uint8_t *table_out, mtl_counts_t *counts);
int mtl_tree_build_pow2_at(const uint8_t *sid32, uint64_t rung_left,
                           const uint8_t *leaf16_hashes, size_t nleaves,
                           uint8_t *table_out);
int mtl_tree_build_pow2(const uint8_t *sid32, const uint8_t *leaf16_hashes,
                        size_t nleaves, uint8_t *table_out);

/* --- 2-way interleaved MTLINT pair experiment (B3 P2) ---
 * Hashes two independent 80-byte MTLINT plaintexts with interleaved
 * Keccak-f rounds; outputs must equal mtl_cshake128_mtlint on each input. */
void mtl_cshake128_mtlint_pair_counted(const uint8_t *in0, const uint8_t *in1,
                                       uint8_t *out0, uint8_t *out1,
                                       mtl_counts_t *counts);
void mtl_cshake128_mtlint_pair(const uint8_t *in0, const uint8_t *in1,
                               uint8_t *out0, uint8_t *out1);

#ifdef __cplusplus
}
#endif

#endif
