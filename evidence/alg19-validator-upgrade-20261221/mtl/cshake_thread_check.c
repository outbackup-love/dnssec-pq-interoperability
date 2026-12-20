#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "mtl_hash.h"

static const uint8_t fixed64[64] = {
  0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
  16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
  32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,
  48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63
};
static const uint8_t leaf128[16] = {
  0x4f,0x50,0x9a,0x96,0xf6,0xee,0xa3,0x0e,
  0x28,0xde,0x4c,0x22,0x71,0xcd,0xf6,0xac
};
static const uint8_t int256[32] = {
  0x41,0x3c,0x78,0x34,0x52,0xbf,0x7d,0xe4,
  0xcb,0xcb,0x38,0x6a,0xe0,0xe7,0xa3,0xab,
  0x7d,0x44,0x08,0x13,0x52,0xae,0x1e,0xde,
  0xdd,0xec,0xad,0xb3,0x5b,0x21,0x0d,0x87
};
static void *worker(void *arg) {
  int *bad = (int *)arg;
  for (int i = 0; i < 200; i++) {
    uint8_t out[32];
    if (mtl_hash_cshake(out, fixed64, 64, 16, "MTLLEAF") != MTL_OK ||
        memcmp(out, leaf128, 16) != 0) (*bad)++;
    if (mtl_hash_cshake(out, fixed64, 64, 32, "MTLINT") != MTL_OK ||
        memcmp(out, int256, 32) != 0) (*bad)++;
  }
  return NULL;
}
int main(void) {
  pthread_t th[8];
  int bad = 0;
  for (int i = 0; i < 8; i++) pthread_create(&th[i], NULL, worker, &bad);
  for (int i = 0; i < 8; i++) pthread_join(th[i], NULL);
  printf("thread_check bad=%d cskahe_calls=%llu keccak_f=%llu setup=%llu\n",
         bad, (unsigned long long)mtl_cshake_count(),
         (unsigned long long)mtl_keccak_f_count(),
         (unsigned long long)mtl_prefix_setup_keccak_f());
  return bad ? 1 : 0;
}
