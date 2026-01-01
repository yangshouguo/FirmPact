/*
 * Reconstructed source-to-sink slice.
 *   entry : sub_427F70 (0x427f70)
 *   sink  : strcpy    (0x44c538)  reached via sobj_add_string (0x427888)
 *
 * All bodies are reconstructed from the IDA decompilation / disassembly of the
 * firmware, preserving control flow, data flow, guards, cleanup paths and the
 * arguments used to build the sink call.
 */

#include <stdlib.h>
#include <string.h>

typedef unsigned int  _DWORD;
typedef unsigned char _BYTE;
typedef int           BOOL;

/* ---- sink: libc strcpy (recovered body, no decompile available) ---------- */
char *strcpy(char *dest, const char *src)
{
  char *d = dest;

  while ((*d++ = *src++) != 0)
    ;
  return dest;
}

/* ---- forward declarations ------------------------------------------------ */
BOOL      sub_426DF8(char a1);
char     *sub_426E60(char *a1);
int       sub_426EEC(int a1);
_DWORD   *sobj_new(void);
int       sub_42761C(int a1);
int       sobj_add_string(_DWORD *a1, int a2);
int       sobj_free(_DWORD *a1);
int       sobj_del(int a1);
int       sub_427F70(_DWORD *a1);

/* ------------------------------------------------------------------------- */
/* 0x426df8 */
BOOL sub_426DF8(char a1)
{
  return a1 == 9 || a1 == 10 || a1 == 13;
}

/* 0x426e60 */
char *sub_426E60(char *a1)
{
  char *v2; // [sp+20h]

  v2 = a1;
  if ( !a1 )
    return 0;
  while ( sub_426DF8(*v2) )
    ++v2;
  return v2;
}

/* 0x426eec */
int sub_426EEC(int a1)
{
  int i; // [sp+18h]

  if ( !a1 )
    return 0;
  for ( i = strlen((const char *)a1) - 1;
        i >= 0 && sub_426DF8(*(_BYTE *)(a1 + i));
        --i )
    *(_BYTE *)(a1 + i) = 0;
  return a1;
}

/* 0x4274a4 */
_DWORD *sobj_new(void)
{
  _DWORD *v1; // [sp+18h]

  v1 = (_DWORD *)malloc(24);
  if ( v1 )
  {
    memset(v1, 0, 24);
    v1[1] = (_DWORD)v1;
    *v1 = v1[1];
  }
  return v1;
}

/* 0x42761c */
int sub_42761C(int a1)
{
  if ( !a1 )
    return -1;
  if ( *(_DWORD *)(a1 + 20) )
  {
    *(_DWORD *)(a1 + 12) += 32;
    *(_DWORD *)(a1 + 20) = (_DWORD)realloc((void *)*(unsigned int *)(a1 + 20),
                                          *(_DWORD *)(a1 + 12) + 1);
  }
  else
  {
    *(_DWORD *)(a1 + 12) = 32;
    *(_DWORD *)(a1 + 20) = (_DWORD)malloc(*(_DWORD *)(a1 + 12) + 1);
  }
  if ( *(_DWORD *)(a1 + 20) )
    return 0;
  else
    return -1;
}

/* 0x427888 -- builds the argument for the strcpy sink */
int sobj_add_string(_DWORD *a1, int a2)
{
  unsigned int v4; // [sp+1Ch]

  if ( !a1 )
    return -1;
  if ( !a2 )
    return 0;
  v4 = strlen((const char *)a2);
  if ( !v4 )
    return 0;
  while ( a1[3] - a1[4] < v4 )
  {
    if ( sub_42761C((int)a1) < 0 )
      return -1;
  }
  strcpy((char *)(a1[5] + a1[4]), (const char *)a2);
  a1[4] += v4;
  return 0;
}

/* 0x4280f0 */
int sobj_free(_DWORD *a1)
{
  if ( !a1 )
    return -1;
  if ( a1[5] )
    free((void *)a1[5]);
  a1[5] = 0;
  a1[3] = 0;
  a1[4] = 0;
  a1[2] = 0;
  return 0;
}

/* 0x427568 */
int sobj_del(int a1)
{
  int result; // $v0

  result = a1;
  if ( a1 )
  {
    if ( *(_DWORD *)(a1 + 20) )
      free((void *)*(unsigned int *)(a1 + 20));
    free((void *)a1);
    return result;
  }
  return result;
}

/* 0x427f70 -- entry */
int sub_427F70(_DWORD *a1)
{
  char   *v1; // $v0
  char   *v2; // $v0
  _DWORD *v4; // [sp+18h]

  if ( !a1 )
    return 0;
  if ( !a1[5] )
    return 0;
  v4 = sobj_new();
  if ( !v4 )
    return 0;
  v1 = (char *)sub_426EEC((int)a1[5]);
  v2 = sub_426E60(v1);
  sobj_add_string(v4, (int)v2);
  sobj_free(a1);
  a1[5] = v4[5];
  a1[4] = v4[4];
  a1[3] = v4[3];
  v4[5] = 0;
  v4[3] = 0;
  v4[4] = v4[3];
  sobj_del((int)v4);
  return a1[5];
}
