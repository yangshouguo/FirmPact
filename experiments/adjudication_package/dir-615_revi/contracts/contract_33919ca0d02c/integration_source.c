/*
 * Reconstruction of the source-to-sink path
 *   buffer_append_string_rfill (0x417950) -> buffer_prepare_append (0x416640) -> memcpy (0x43f198)
 *
 * contract_id: contract_33919ca0d02c
 *
 * Bodies are reconstructed from the inlined IDA decompilation for
 *   buffer_append_string_rfill and buffer_prepare_append.
 * memcpy (0x43f198) is an imported libc symbol in the target (export-type:
 * disassembly-fallback, body: ".extern memcpy"); its copy semantics are
 * reproduced here so the path is self-contained and linkable.
 */

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

typedef unsigned int uint32_t;

/*
 * Buffer layout (matches the int[3] representation the decompiler used:
 *   b[0] = ptr (char *), b[1] = used length, b[2] = allocated size).
 * Modeled as a struct so the backing-store pointer stays a real pointer
 * and the ABI-visible layout (12 bytes on MIPS o32) is unchanged.
 */
typedef struct buffer {
  char *ptr;         /* b[0] */
  int used;          /* b[1] */
  unsigned int size; /* b[2] */
} buffer;

/* External runtime/helper symbols used by the reconstructed path. */
extern size_t strlen(const char *s);
extern void *malloc(size_t size);
extern void *realloc(void *ptr, size_t size);
extern void *memset(void *s, int c, size_t n);
extern void _assert(const char *expr, const char *file, int line, const char *func);

/*
 * buffer_prepare_append - 0x416640
 *
 * Ensures room for `a2` additional bytes starting at the current length,
 * growing the backing store in 64-byte rounded chunks.
 */
int buffer_prepare_append(buffer *a1, int a2)
{
  if (!a1)
    return -1;

  if (a1->size)
  {
    if (a1->size < (unsigned int)(a2 + a1->used))
    {
      unsigned int v5 = (a2 + a1->size) & 0xFFFFFFC0;
      char *v6 = a1->ptr;
      v5 += 64;
      a1->size = v5;
      a1->ptr = realloc(v6, v5);
      if (!a1->ptr)
        _assert("b->ptr", "buffer.c", 120, "buffer_prepare_append");
    }
  }
  else
  {
    unsigned int v8 = (a2 & 0xFFFFFFC0) + 64;
    a1->size = v8;
    a1->ptr = malloc(v8);
    a1->used = 0;
    if (!a1->ptr)
      _assert("b->ptr", "buffer.c", 112, "buffer_prepare_append");
  }
  return 0;
}

/*
 * memcpy - 0x43f198 (sink)
 *
 * Imported libc symbol. Byte-exact forward copy semantics.
 */
void *memcpy(void *dest, const void *src, size_t n)
{
  unsigned char *d = (unsigned char *)dest;
  const unsigned char *s = (const unsigned char *)src;
  size_t i;

  for (i = 0; i < n; i++)
    d[i] = s[i];
  return dest;
}

/*
 * buffer_append_string_rfill - 0x417950 (entry)
 *
 * Appends the first min(strlen(a2), a3) bytes of string a2 to buffer a1,
 * right-padding with spaces (0x20) up to a3 bytes and NUL-terminating.
 */
int buffer_append_string_rfill(buffer *a1, const char *a2, unsigned int a3)
{
  unsigned int v7; /* $s3 */
  unsigned int v8; /* $v1 */
  int v9;          /* $a0 */
  int v10;         /* $v0 */
  char *v11;       /* $v1 */

  if (!a2 || !a1)
    return -1;
  v7 = a3;
  v8 = strlen(a2);
  if (v8 < a3)
    v7 = v8;
  buffer_prepare_append(a1, a3 + 1);
  v9 = a1->used;
  if (!v9)
  {
    a1->used = 1;
    v9 = 1;
  }
  memcpy(a1->ptr + v9 - 1, a2, v7);
  if (v7 < a3)
    memset(a1->ptr + a1->used - 1 + v7, 32, a3 - v7);
  v10 = a3 + a1->used;
  v11 = a1->ptr + v10;
  a1->used = v10;
  *(v11 - 1) = 0;
  return 0;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: _assert */
void _assert(const char *condition, const char *file, int line,
             const char *function)
{
  fprintf(stderr, "Assertion failed: %s, file %s, line %d, function %s\n",
          condition, file, line, function);
  abort();
}
