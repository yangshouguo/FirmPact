/*
 * LLVMFuzzerTestOneInput driver for buffer_append_string_rfill (0x417950).
 *
 * Seed ABI (all little-endian):
 *   bytes [0..3]  : uint32_t a3  (right-fill length parameter)
 *   bytes [4..N]  : const char *a2 (NUL-terminated string)
 *
 * The buffer object is a fresh, structurally valid caller-style buffer
 * (ptr=NULL, used=0, size=0); the entry grows it via buffer_prepare_append.
 * The interesting boundary a3 == 0xFFFFFFFF wraps a3+1 to 0 inside
 * buffer_prepare_append, producing a small (64-byte) allocation while the
 * copy/fill length stays large, which drives the reconstructed memcpy/memset
 * sink into a heap overflow.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/* Mirrors the reconstructed buffer layout (ptr, used, size). */
typedef struct fuzz_buffer {
  char *ptr;
  int used;
  unsigned int size;
} fuzz_buffer;

/* Entry prototype matching the reconstructed definition. */
int buffer_append_string_rfill(struct buffer *a1, const char *a2, unsigned int a3);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  uint32_t a3 = 0;
  const uint8_t *str_data;
  size_t str_len;
  char *a2;
  fuzz_buffer fb;
  size_t i;

  if (Size < 4) {
    str_data = Data;
    str_len = Size;
    a3 = 0;
  } else {
    a3 = (uint32_t)Data[0]
       | ((uint32_t)Data[1] << 8)
       | ((uint32_t)Data[2] << 16)
       | ((uint32_t)Data[3] << 24);
    str_data = Data + 4;
    str_len = Size - 4;
  }

  a2 = (char *)malloc(str_len + 1);
  if (!a2)
    return 0;
  for (i = 0; i < str_len; i++)
    a2[i] = (char)str_data[i];
  a2[str_len] = '\0';

  /* Fresh, structurally valid caller-style buffer. */
  fb.ptr = NULL;
  fb.used = 0;
  fb.size = 0;

  buffer_append_string_rfill((struct buffer *)&fb, a2, a3);

  free(fb.ptr);
  free(a2);
  return 0;
}
