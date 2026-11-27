/*
 * FirmFuzz libFuzzer harness driver
 *
 *   entry : buffer_append_string_rfill  @ 0x4191c0
 *   sink  : malloc                      @ 0x4415dc  (initial allocation path)
 *
 * The reconstructed entry signature is:
 *     int buffer_append_string_rfill(buffer *b, const char *a2, size_t a3);
 *
 * Note: the runtime_api_contract entry_binding.invocation
 * ("buffer_append_string_rfill(argc, argv);") is a generic argc/argv
 * template that does not type-check against the reconstructed 3-argument
 * definition, so this driver invokes the real signature directly.
 *
 * Seed ABI (all multi-byte fields little-endian):
 *   byte 0        : config flags
 *                     bit0 = 0 -> fresh empty buffer (b.size=0, malloc path)
 *                     bit0 = 1 -> pre-allocated 64-byte buffer (realloc path)
 *   bytes 1..8    : a3 (size_t)
 *   bytes 9..12   : initial b.used (uint32), only honored in bit0=1 mode and
 *                   clamped to [0,64] to preserve the used<=size invariant
 *   bytes 13..end : a2 string bytes; the harness NUL-terminates them so
 *                   strlen(a2) is always bounded inside the testcase buffer
 *
 * No runtime APIs are called or implemented here: agent5_callable_apis and
 * agent5_generated_apis are empty for this contract, and all firmfuzz_*
 * input/env helpers are forbidden. Sink observation for malloc is performed
 * by the runner-injected allocator/sink-hook runtime, not by this driver.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

typedef struct {
  char    *ptr;   /* +0: backing storage */
  uint32_t used;  /* +4: current length */
  uint32_t size;  /* +8: allocated capacity */
} buffer;

int buffer_append_string_rfill(buffer *b, const char *a2, size_t a3);
int buffer_prepare_append(buffer *b, uint32_t need);

static uint64_t rd64_le(const uint8_t *p) {
  uint64_t v = 0;
  for (unsigned i = 0; i < 8; ++i)
    v |= ((uint64_t)p[i]) << (8u * i);
  return v;
}

static uint32_t rd32_le(const uint8_t *p) {
  uint32_t v = 0;
  for (unsigned i = 0; i < 4; ++i)
    v |= ((uint32_t)p[i]) << (8u * i);
  return v;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size < 1)
    return 0;

  const uint8_t mode = Data[0];

  size_t a3 = 0;
  if (Size >= 9) {
    a3 = (size_t)rd64_le(Data + 1);
  } else {
    for (size_t i = 1; i < Size; ++i)
      a3 = (a3 << 8) | Data[i];
  }

  uint32_t used = 0;
  const uint8_t *str_start;
  size_t str_len;

  if (Size >= 13) {
    used = rd32_le(Data + 9);
    str_start = Data + 13;
    str_len = Size - 13;
  } else {
    str_start = Data + Size;
    str_len = 0;
  }

  /* NUL-terminated copy of the string so strlen(a2) stays in-bounds. */
  char *a2 = (char *)malloc(str_len + 1);
  if (!a2)
    return 0;
  if (str_len)
    memcpy(a2, str_start, str_len);
  a2[str_len] = '\0';

  buffer b;
  b.ptr = NULL;
  b.used = 0;
  b.size = 0;

  if (mode & 1u) {
    /* Pre-allocated 64-byte buffer: reaches the realloc resize path when
     * a3 pushes need + used past the current capacity. */
    b.ptr = (char *)malloc(64);
    if (!b.ptr) {
      free(a2);
      return 0;
    }
    memset(b.ptr, 0, 64);
    b.size = 64;
    if (used > 64)
      used = 64; /* keep the caller-invariant used <= size */
    b.used = used;
  }

  (void)buffer_append_string_rfill(&b, a2, a3);

  /* b.ptr may have been replaced by realloc; a single free of the current
   * pointer is correct for both the fresh and pre-allocated modes. */
  free(b.ptr);
  free(a2);
  return 0;
}
