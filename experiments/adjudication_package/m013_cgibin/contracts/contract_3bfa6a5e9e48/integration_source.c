/*
 * recon.c - reconstructed source-to-sink path for contract_3bfa6a5e9e48
 *
 * Path: sub_4164C0 (entry, 0x4164c0)
 *         -> sobj_add_string (0x414f30)
 *              -> strcpy (sink, 0x435370)
 *
 * Taint closure also reconstructed: sobj_new, sobj_del, sobj_free, sub_414EA4.
 *
 * The decompiler keeps raw 32-bit MIPS registers/addresses in `int` locals and
 * `_DWORD` (32-bit word) struct fields.  To compile cleanly on a 64-bit host
 * while preserving those 32-bit storage semantics, every integer<->pointer
 * conversion is routed through `uintptr_t` (pointer-sized, no lossy-cast
 * warning).  The on-path control flow, callsite argument counts, trim loops and
 * field-copy sequence are unchanged from the decompile.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "recon.h"

/* ------------------------------------------------------------------------- */
/* Sink: strcpy (0x435370).                                                   */
/* .extern in the firmware export (libc endpoint).  Reconstructed with the    */
/* standard NUL-terminated byte-copy semantics, returning dest.               */
/* ------------------------------------------------------------------------- */
char *strcpy(char *dest, const char *src)
{
  char *ret = dest;

  while ((*dest++ = *src++) != 0)
    ;
  return ret;
}

/* ------------------------------------------------------------------------- */
/* sub_414EA4 (0x414ea4)                                                      */
/* Grow the sobj string buffer: capacity at +12, used length at +16, buffer   */
/* pointer at +20.  Returns 0 on success, -1 on failure.                      */
/* ------------------------------------------------------------------------- */
int sub_414EA4(int a1)
{
  void *v2; /* $a0 */
  int v3;   /* $a1 */
  int v4;   /* $v1 */

  if (!a1)
    return -1;
  v2 = *(void **)(uintptr_t)(a1 + 20);
  if (v2)
  {
    v3 = *(_DWORD *)(uintptr_t)(a1 + 12);
    *(_DWORD *)(uintptr_t)(a1 + 12) = v3 + 32;
    *(_DWORD *)(uintptr_t)(a1 + 20) = (_DWORD)(uintptr_t)realloc(v2, v3 + 33);
  }
  else
  {
    *(_DWORD *)(uintptr_t)(a1 + 12) = 32;
    *(_DWORD *)(uintptr_t)(a1 + 20) = (_DWORD)(uintptr_t)malloc(0x21u);
  }
  v4 = 0;
  if (!*(_DWORD *)(uintptr_t)(a1 + 20))
    return -1;
  return v4;
}

/* ------------------------------------------------------------------------- */
/* sobj_new (0x415fc0)                                                        */
/* ------------------------------------------------------------------------- */
_DWORD *sobj_new(void)
{
  _DWORD *result; /* $v0 */

  result = malloc(0x18u);
  if (result)
  {
    result[2] = 0;
    result[3] = 0;
    result[4] = 0;
    result[5] = 0;
    result[1] = (_DWORD)(uintptr_t)result;
    *result = (_DWORD)(uintptr_t)result;
  }
  return result;
}

/* ------------------------------------------------------------------------- */
/* sobj_del (0x414d64)                                                        */
/* ------------------------------------------------------------------------- */
void sobj_del(_DWORD *ptr)
{
  void *v2; /* $a0 */

  if (ptr)
  {
    v2 = (void *)(uintptr_t)ptr[5];
    if (v2)
      free(v2);
    free(ptr);
  }
}

/* ------------------------------------------------------------------------- */
/* sobj_free (0x414cf8)                                                       */
/* ------------------------------------------------------------------------- */
int sobj_free(_DWORD *a1)
{
  int result; /* $v0 */
  void *v3;   /* $a0 */

  result = -1;
  if (a1)
  {
    v3 = (void *)(uintptr_t)a1[5];
    if (v3)
      free(v3);
    a1[2] = 0;
    a1[5] = 0;
    a1[3] = 0;
    a1[4] = 0;
    return 0;
  }
  return result;
}

/* ------------------------------------------------------------------------- */
/* sobj_add_string (0x414f30) - on path, contains the sink call.              */
/* Called with 2 arguments ($a0 = sobj, $a1 = string).                        */
/* ------------------------------------------------------------------------- */
int sobj_add_string(_DWORD *a1, const char *a2)
{
  int v4;     /* $v1 */
  size_t v5;  /* $s1 */
  int v6;     /* $v0 */
  int v7;     /* $v1 */

  if (!a1)
    return -1;
  v4 = 0;
  if (a2)
  {
    v5 = strlen(a2);
    if (v5)
    {
      while (1)
      {
        v7 = a1[4];
        if (a1[3] - v7 >= v5)
          break;
        v6 = sub_414EA4((int)(uintptr_t)a1);
        v4 = -1;
        if (v6 < 0)
          return v4;
      }
      strcpy((char *)(uintptr_t)(a1[5] + v7), a2);
      v4 = 0;
      a1[4] += v5;
    }
    else
    {
      return 0;
    }
  }
  return v4;
}

/* ------------------------------------------------------------------------- */
/* sub_4164C0 (0x4164c0) - entry function.                                    */
/*                                                                           */
/* Callsite evidence: sobj_free ($a0 only) and sobj_del ($a0 only) are called */
/* with exactly one argument each; sobj_add_string is called with two         */
/* arguments ($a0 = v3, $a1 = v5); sub_414EA4 is called with one argument.    */
/* ------------------------------------------------------------------------- */
int sub_4164C0(int a1)
{
  int result;  /* $v0 */
  _DWORD *v3;  /* $s0 */
  char *v4;    /* $s1 */
  char *v5;    /* $a1 */
  size_t v6;   /* $v0 */
  char *v7;    /* $v1 */
  int v8;      /* $a0 */
  int v9;      /* $a1 */
  bool v10;    /* dc */
  int v11;     /* $v1 */
  int v12;     /* $a0 */
  int v13;     /* $v1 */

  if (!a1)
    return 0;
  result = 0;
  if (!*(_DWORD *)(uintptr_t)(a1 + 20))
    return result;
  v3 = sobj_new();
  if (!v3)
    return 0;
  v4 = *(char **)(uintptr_t)(a1 + 20);
  v5 = 0;
  if (v4)
  {
    v6 = strlen(*(const char **)(uintptr_t)(a1 + 20));
    v7 = &v4[v6];
    v8 = v6 - 1;
    while (1)
    {
      v5 = v4;
      if (v8 < 0)
        break;
      v9 = *(v7 - 1);
      --v8;
      if ((unsigned char)(v9 - 9) >= 2u)
      {
        v10 = v9 != 13;
        v5 = v4;
        if (v10)
          break;
      }
      *--v7 = 0;
    }
    while (1)
    {
      v11 = *v5;
      if ((unsigned char)(v11 - 9) >= 2u && v11 != 13)
        break;
      ++v5;
    }
  }
  sobj_add_string(v3, v5);
  sobj_free((_DWORD *)(uintptr_t)a1);
  v12 = v3[3];
  v13 = v3[4];
  *(_DWORD *)(uintptr_t)(a1 + 20) = v3[5];
  *(_DWORD *)(uintptr_t)(a1 + 12) = v12;
  *(_DWORD *)(uintptr_t)(a1 + 16) = v13;
  v3[5] = 0;
  v3[3] = 0;
  v3[4] = 0;
  sobj_del(v3);
  return *(_DWORD *)(uintptr_t)(a1 + 20);
}
