/*
 * Reconstructed source-to-sink path (contract_45190f3953ee)
 *
 *   entry : buffer_append_string_rfill  @ 0x4191c0
 *   sink  : malloc                      @ 0x4415dc  (external libc import)
 *
 * Path:
 *   buffer_append_string_rfill
 *     -> buffer_prepare_append        @ 0x417eb0
 *          -> realloc (0x441580)  [resize path]
 *          -> malloc  (0x4415dc)  [SINK: initial allocation path]
 *
 * The two in-scope functions are reconstructed from their IDA decompilation.
 * malloc / realloc / strlen / memcpy / memset are external library imports;
 * malloc is the sink endpoint and is resolved against the runtime allocator
 * (its disassembly export is the bare import `.extern malloc`, so it carries
 * no reconstructible body of its own).
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

typedef uint32_t _DWORD;
typedef uint8_t  _BYTE;

/*
 * Buffer layout (offsets from a1):
 *   +0 : pointer to backing storage
 *   +4 : current length
 *   +8 : allocated capacity
 */
typedef struct {
  char    *ptr;   /* +0: backing storage */
  uint32_t used;  /* +4: current length */
  uint32_t size;  /* +8: allocated capacity */
} buffer;

/* internal assertion helper, callee 0x441610
 * glibc __assert(expr, file, line, func): the 4th register-carried ABI
 * argument is the function name string. */
void _assert(const char *expr, const char *file, int line, const char *func);

int buffer_append_string_rfill(buffer *b, const char *a2, size_t a3);
int buffer_prepare_append(buffer *b, uint32_t need);

/*
 * buffer_append_string_rfill
 * func-address: 0x4191c0
 * callers: none
 * callees: 0x417eb0 (buffer_prepare_append), 0x4414b8 (strlen),
 *          0x4415bc (memcpy), 0x44161c (memset)
 */
int buffer_append_string_rfill(buffer *b, const char *a2, size_t a3)
{
  size_t v7;      // $s3
  size_t v8;      // $v1
  uint32_t v9;    // $a0
  size_t v10;     // $v0
  size_t v11;     // $v1

  if ( !a2 || !b )
    return -1;
  v7 = a3;
  v8 = strlen(a2);
  if ( v8 < a3 )
    v7 = v8;
  /* callsite: buffer_prepare_append(b, a3 + 1) -- 2 args */
  buffer_prepare_append(b, (uint32_t)(a3 + 1));
  v9 = b->used;
  if ( !v9 )
  {
    b->used = 1;
    v9 = 1;
  }
  memcpy(b->ptr + v9 - 1, a2, v7);
  if ( v7 < a3 )
    memset(b->ptr + b->used - 1 + v7, 32, a3 - v7);
  v10 = a3 + b->used;
  v11 = (size_t)(b->ptr + v10);
  b->used = v10;
  *(uint8_t *)(v11 - 1) = 0;
  return 0;
}

/*
 * buffer_prepare_append
 * func-address: 0x417eb0
 * callers: 0x416e20, 0x417fc0, 0x418378, 0x41854c, 0x4185ec, 0x4187c4,
 *          0x418cdc, 0x418d9c, 0x418fe0, 0x4191c0
 * callees: 0x441580 (realloc), 0x4415dc (malloc), 0x441610 (_assert)
 *
 * Buffer layout (offsets from b):
 *   +0 : pointer to backing storage
 *   +4 : current length
 *   +8 : allocated capacity
 */
int buffer_prepare_append(buffer *b, uint32_t need)
{
  uint32_t v4;   // $a0  capacity
  uint32_t v5;   // $a1  new capacity
  char *v6;      // $a0  old ptr
  char *v7;      // $v0  realloc result
  uint32_t v8;   // $a0  initial capacity
  char *v9;      // $v0  malloc result

  if ( !b )
    return -1;
  v4 = b->size;
  if ( v4 )
  {
    if ( v4 < need + b->used )
    {
      v5 = (need + v4) & 0xFFFFFFC0u;
      v6 = b->ptr;
      v5 += 64;
      b->size = v5;
      v7 = realloc(v6, v5);
      b->ptr = v7;
      if ( !v7 )
        _assert("b->ptr", "buffer.c", 120, "buffer_prepare_append");
    }
  }
  else
  {
    v8 = (need & 0xFFFFFFC0u) + 64;
    b->size = v8;
    v9 = malloc(v8);        /* SINK: initial allocation */
    b->used = 0;
    b->ptr = v9;
    if ( !v9 )
      _assert("b->ptr", "buffer.c", 112, "buffer_prepare_append");
  }
  return 0;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: _assert
 * __assert @ 0x441580: glibc-style assertion helper.
 * ABI ($a0-$a3): expr, file, line, func — the 4th argument is the
 * caller's function-name string and must be part of the signature so it
 * matches the prototype at the top of this file and the 4-arg call sites
 * in buffer_prepare_append. */
void _assert(const char *expr, const char *file, int line, const char *func)
{
  (void)func;
  fprintf(stderr, "%s:%d: %s: Assertion `%s' failed.\n", file, line, func, expr);
  abort();
}
