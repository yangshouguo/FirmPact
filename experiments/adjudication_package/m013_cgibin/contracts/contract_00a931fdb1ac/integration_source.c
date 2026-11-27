/*
 * contract_00a931fdb1ac  --  reconstructed source-to-sink path
 *
 *   entry : sub_4150A8   (0x4150A8)
 *   sink  : strcpy       (0x435370, firmware import ".extern strcpy")
 *
 *   path  : sub_4150A8 --> sobj_add_string --> strcpy
 *           sub_4150A8 --> sobj_free
 *           sobj_add_string --> sub_414EA4 (buffer growth loop)
 *
 * Bodies are reconstructed from the supplied IDA decompilation; the
 * entry callsite was cross-checked against the MIPS o32 disassembly.
 * The sink itself has no decompiled body (it is an imported libc
 * symbol) and is provided by libc_strcpy.c.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int _DWORD;

/*
 * sobj object layout (32-bit offsets taken from the disassembly):
 *   +0x00 field0  (not used on this path)
 *   +0x04 field1  (not used on this path)
 *   +0x08 field2  (cleared by sobj_free)
 *   +0x0C cap     capacity in bytes      (a1[3])
 *   +0x10 len     used length in bytes   (a1[4])
 *   +0x14 buf     data buffer pointer    (a1[5])
 */
typedef struct sobj
{
  _DWORD field0;  /* +0x00 */
  _DWORD field1;  /* +0x04 */
  _DWORD field2;  /* +0x08 */
  _DWORD cap;     /* +0x0C */
  _DWORD len;     /* +0x10 */
  void  *buf;     /* +0x14 */
} sobj_t;

int sub_414EA4(sobj_t *a1);
int sobj_free(sobj_t *a1);
int sobj_add_string(sobj_t *a1, const char *a2);
int sub_4150A8(sobj_t *a1, const char *a2, ...);

/* 0x414EA4: grow the sobj backing buffer by 32 bytes. */
int sub_414EA4(sobj_t *a1)
{
  void *v2;  /* $a0 */
  int v3;    /* $a1 */
  int v4;    /* $v1 */

  if ( !a1 )
    return -1;
  v2 = a1->buf;
  if ( v2 )
  {
    v3 = a1->cap;
    a1->cap = v3 + 32;
    a1->buf = realloc(v2, v3 + 33);
  }
  else
  {
    a1->cap = 32;
    a1->buf = malloc(0x21u);
  }
  v4 = 0;
  if ( !a1->buf )
    return -1;
  return v4;
}

/* 0x414CF8: release the sobj backing buffer and reset its fields. */
int sobj_free(sobj_t *a1)
{
  int result;  /* $v0 */
  void *v3;    /* $a0 */

  result = -1;
  if ( a1 )
  {
    v3 = a1->buf;
    if ( v3 )
      free(v3);
    a1->field2 = 0;
    a1->buf = 0;
    a1->cap = 0;
    a1->len = 0;
    return 0;
  }
  return result;
}

/*
 * 0x414F30: append the NUL-terminated string a2 to the sobj, growing
 * the backing buffer as needed, then strcpy it into place.
 */
int sobj_add_string(sobj_t *a1, const char *a2)
{
  int v4;      /* $v1 */
  size_t v5;   /* $s1 */
  int v6;      /* $v0 */
  int v7;      /* $v1 */

  if ( !a1 )
    return -1;
  v4 = 0;
  if ( a2 )
  {
    v5 = strlen(a2);
    if ( v5 )
    {
      while ( 1 )
      {
        v7 = a1->len;
        if ( a1->cap - v7 >= v5 )
          break;
        v6 = sub_414EA4(a1);
        v4 = -1;
        if ( v6 < 0 )
          return v4;
      }
      strcpy((char *)a1->buf + v7, a2);
      v4 = 0;
      a1->len += v5;
    }
    else
    {
      return 0;
    }
  }
  return v4;
}

/*
 * 0x4150A8: entry point.  Formats (a2, ...) into a 1024-byte stack
 * buffer with vsnprintf, then appends the result to the sobj.
 *
 * The sobj_add_string callsite at 0x415120 moves exactly two argument
 * registers ($a0 = a1, $a1 = s) in the MIPS o32 disassembly, matching
 * the two-argument callee; the "required_arg_count = 4" hint is an
 * unresolved argument-count risk, so no extra argument is materialised.
 */
int sub_4150A8(sobj_t *a1, const char *a2, ...)
{
  int result;    /* $v0 */
  char s[1028];  /* [sp+1Ch] */
  va_list arg;   /* [sp+438h] */

  va_start(arg, a2);
  result = -1;
  if ( a1 )
  {
    sobj_free(a1);
    result = 0;
    if ( a2 )
    {
      vsnprintf(s, 0x400u, a2, arg);
      s[1023] = 0;
      sobj_add_string(a1, s);
      return 0;
    }
  }
  return result;
}
