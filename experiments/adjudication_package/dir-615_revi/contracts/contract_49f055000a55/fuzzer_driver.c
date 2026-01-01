/*
 * libFuzzer driver for entry function: bitset_init
 *
 * Source-to-sink path:
 *   bitset_init(a1) --> calloc((unsigned int)(a1 + 31) >> 5, 4)   [sink]
 *
 * The attacker-controlled field is the bit count `a1`, which is decoded
 * from the first sizeof(int) fuzz bytes (little-endian). Large values of
 * `a1` drive the calloc size upward (resource exhaustion / allocation
 * amplification), which is the modeled sink for this contract.
 *
 * The reconstructed core source (core_sources/bitset_init.c) is compiled
 * and linked by the runner; this driver only declares and invokes the
 * entry function.
 */

#include <stddef.h>
#include <stdint.h>

/* Reconstructed entry definition: int *bitset_init(int a1) */
int *bitset_init(int a1);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  int a1 = 0;

  /* Decode the fuzzed bit count from up to sizeof(int) input bytes. */
  for (size_t i = 0; i < size && i < sizeof(a1); i++) {
    a1 |= ((int)data[i]) << (8 * (int)i);
  }

  /*
   * Invoke the entry with the fuzzed bit count. The return handle is
   * intentionally not freed here: the primary allocation is performed by
   * the calloc sink and observed through the runner's resource/sanitizer
   * monitor (RSS growth and OOM/timeout detection).
   */
  (void)bitset_init(a1);

  return 0;
}
