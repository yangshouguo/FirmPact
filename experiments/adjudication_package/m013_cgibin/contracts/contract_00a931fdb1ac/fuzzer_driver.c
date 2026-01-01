/*
 * libFuzzer driver for entry sub_4150A8 (contract_00a931fdb1ac)
 *
 *   entry : sub_4150A8   (reconstructed signature: int sub_4150A8(sobj_t*, const char*, ...))
 *   sink  : strcpy       (reached via sobj_add_string)
 *
 * The entry frees/resets the passed sobj, then formats (a2, ...) with
 * vsnprintf into a 1024-byte stack buffer and appends the result to the
 * sobj. sobj_add_string grows the sobj backing buffer and then strcpy's
 * the formatted string into place (the memory-corruption sink).
 *
 * Testcase-byte framing (kept explicit and simple for seed ABI):
 *   - first half  -> NUL-terminated format string (a2)
 *   - second half -> NUL-terminated string vararg (%s payload)
 *   - first 4 bytes -> integer vararg for %d-style directives
 * A sobj_t object is always allocated on the stack with real storage
 * (a genuine struct, not an extern/global pointer address) and zeroed;
 * the entry owns growing its buf via malloc/realloc, and the driver
 * releases it afterwards.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int _DWORD;

typedef struct sobj {
  _DWORD field0;  /* +0x00 */
  _DWORD field1;  /* +0x04 */
  _DWORD field2;  /* +0x08 */
  _DWORD cap;     /* +0x0C */
  _DWORD len;     /* +0x10 */
  void  *buf;     /* +0x14 */
} sobj_t;

/* Reconstructed entry (body lives in reconstruction.c). */
int sub_4150A8(sobj_t *a1, const char *a2, ...);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  sobj_t obj;
  memset(&obj, 0, sizeof(obj));

  /* Bounded, NUL-terminated format string from the first half. */
  char fmt[512];
  size_t fmt_len = size / 2;
  if (fmt_len > sizeof(fmt) - 1)
    fmt_len = sizeof(fmt) - 1;
  if (fmt_len)
    memcpy(fmt, data, fmt_len);
  fmt[fmt_len] = '\0';

  /* Bounded, NUL-terminated %s payload from the remainder. */
  char argbuf[2048];
  size_t rest_len = size - fmt_len;
  if (rest_len > sizeof(argbuf) - 1)
    rest_len = sizeof(argbuf) - 1;
  if (rest_len)
    memcpy(argbuf, data + fmt_len, rest_len);
  argbuf[rest_len] = '\0';

  /* Integer vararg derived from the first few bytes. */
  unsigned int intval = 0;
  for (size_t i = 0; i < size && i < 4; ++i)
    intval = (intval << 8) | data[i];

  sub_4150A8(&obj, fmt, (const char *)argbuf, (int)intval);

  /* Release the sobj backing buffer grown by the entry. */
  if (obj.buf)
    free(obj.buf);

  return 0;
}
