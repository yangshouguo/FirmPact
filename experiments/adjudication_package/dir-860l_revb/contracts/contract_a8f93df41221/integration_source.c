/*
 * Reconstruction for contract_a8f93df41221
 * Entry function : sub_4293B0  (0x4293B0)
 * Sink function  : strcpy      (0x44C538, libc)
 * Target         : MIPS o32 firmware (32-bit), IDA decompile semantics.
 *
 * All source_to_sink_functions are reconstructed from their inlined
 * decompile output.  Function bodies, control flow, labels, cleanup
 * paths, global storage shape and sink-argument construction are
 * preserved.  Only libc primitives (malloc/free/realloc/memset/strlen/
 * strcpy/fgetc/_fgetc_unlocked) and the empty-string constant at
 * 0x439F70 are provided as external/global storage.
 *
 * Variadic-callsite note (sobj_del): the callsites sobj_del((int)v8),
 * sobj_del((int)v10) and the sobj_del() calls in LABEL_24 carry
 * evidence_kind=unresolved_argument_count_risks.  The 0x4293B0
 * disassembly (0x429544, 0x42967C, 0x429698) shows a single argument
 * in $a0 for each call and callee sobj_del declares exactly one formal
 * parameter; the "required_arg_count:4" mips_o32_asm source is a
 * bounded-window artifact (registers loaded for other calls).  No
 * additional argument value/position is proven, so the calls are kept
 * at their proven single-argument form rather than inventing arguments.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int  _DWORD;
typedef unsigned char _BYTE;
typedef int           BOOL;

#ifndef __fastcall
#define __fastcall
#endif

extern int _fgetc_unlocked(FILE *stream);

/* Global storage referenced by sobj_get_string (fallback empty string, 0x439F70). */
char unk_439F70 = 0;

/* ---- forward declarations ---- */
_DWORD *sobj_new(void);
int sobj_add_string(_DWORD *a1, int a2);
int sobj_add_char(_DWORD *a1, char a2);
int sobj_del(int a1);
void *sobj_get_string(int a1);
int sobj_get_length(int a1);
int sobj_xstream_eatwhite(int a1);
int sobj_xstream_read(int a1, int a2, int a3, int a4);
int sobj_xstream_read_esc(int a1, _DWORD *a2, char *a3, int *a4, char a5);
_DWORD *sub_426A50(_DWORD *a1, _DWORD *a2, int a3);
BOOL sub_426B04(_DWORD *a1);
_DWORD *sub_426B44(_DWORD *a1, int a2);
int sub_426B94(int a1);
_DWORD *sub_426ABC(_DWORD *a1, int a2);
BOOL sub_426C0C(char a1);
int *sub_427070(int *a1);
int sub_42761C(int a1);
int sub_428E38(char a1, char *a2);
int xs_getc(int *a1);
int xs_ungetc(int a1, int a2);
int sub_4293B0(int a1, int *a2, char a3, char *a4);

/* ------------------------------------------------------------------ */
/* Entry function: sub_4293B0                                          */
/* ------------------------------------------------------------------ */
int __fastcall sub_4293B0(int a1, int *a2, char a3, char *a4)
{
  void *string; // $v0
  int v6; // [sp+18h]
  int v7; // [sp+1Ch]
  _DWORD *v8; // [sp+20h]
  _DWORD *v10; // [sp+28h]
  _BYTE v11[4]; // [sp+2Ch] BYREF

  v10 = sobj_new();
  v6 = 0;
  v7 = 0;
  v8 = 0;
  if ( !v10 )
  {
    v7 = 1;
    goto LABEL_24;
  }
  if ( sobj_add_string(v10, (int)a4) < 0 )
  {
    v7 = 1;
    goto LABEL_24;
  }
  if ( a3 && sobj_add_char(v10, a3) < 0 )
  {
    v7 = 1;
    goto LABEL_24;
  }
  while ( 1 )
  {
    v8 = sobj_new();
    if ( !v8 )
    {
      v7 = 1;
      goto LABEL_24;
    }
    sobj_xstream_eatwhite(a1);
    string = sobj_get_string((int)v10);
    v6 = sobj_xstream_read(a1, (int)v8, (int)string, (int)v11);
    if ( !v6 )
    {
      v7 = 1;
      goto LABEL_24;
    }
    if ( sobj_get_length((int)v8) )
      sub_426B44(v8, (int)a2);
    else
      sobj_del((int)v8);
    v8 = 0;
    if ( a3 == v6 )
      goto LABEL_24;
    if ( a4 && sub_428E38(v6, a4) )
      break;
LABEL_23:
    if ( v6 == -1 )
      goto LABEL_24;
  }
  v8 = sobj_new();
  if ( !v8 )
  {
    v7 = 1;
    goto LABEL_24;
  }
  if ( sobj_add_char(v8, v6) >= 0 )
  {
    sub_426B44(v8, (int)a2);
    v8 = 0;
    goto LABEL_23;
  }
  v7 = 1;
LABEL_24:
  if ( v8 )
    sobj_del((int)v8);
  if ( v10 )
    sobj_del((int)v10);
  if ( !v7 )
    return v6;
  sub_427070(a2);
  return 0;
}

/* ------------------------------------------------------------------ */
/* sobj_add_string (0x427888) - contains the sink call strcpy          */
/* ------------------------------------------------------------------ */
int __fastcall sobj_add_string(_DWORD *a1, int a2)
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

/* ------------------------------------------------------------------ */
/* sobj_xstream_eatwhite (0x428EBC)                                    */
/* ------------------------------------------------------------------ */
int __fastcall sobj_xstream_eatwhite(int a1)
{
  int v2; // [sp+18h]

  while ( 1 )
  {
    v2 = xs_getc((int *)a1);
    if ( v2 == -1 )
      break;
    if ( !sub_426C0C(v2) )
    {
      xs_ungetc(v2, a1);
      return v2;
    }
  }
  return v2;
}

/* ------------------------------------------------------------------ */
/* sobj_add_char (0x427780)                                            */
/* ------------------------------------------------------------------ */
int __fastcall sobj_add_char(_DWORD *a1, char a2)
{
  int v3; // $v0

  if ( !a1 )
    return -1;
  if ( a1[3] == a1[4] && sub_42761C((int)a1) < 0 )
    return -1;
  v3 = a1[4];
  *(_BYTE *)(a1[5] + v3) = a2;
  a1[4] = v3 + 1;
  *(_BYTE *)(a1[5] + a1[4]) = 0;
  return 0;
}

/* ------------------------------------------------------------------ */
/* sobj_del (0x427568)                                                 */
/* ------------------------------------------------------------------ */
int __fastcall sobj_del(int a1)
{
  int result; // $v0

  result = a1;
  if ( a1 )
  {
    if ( *(_DWORD *)(a1 + 20) )
      free((void *)*(unsigned int *)(a1 + 20));
    free((void *)a1);
    return 0;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* sobj_get_string (0x427C8C)                                          */
/* ------------------------------------------------------------------ */
void *__fastcall sobj_get_string(int a1)
{
  if ( !a1 )
    return 0;
  if ( *(_DWORD *)(a1 + 20) )
    return (void *)*(unsigned int *)(a1 + 20);
  return &unk_439F70;
}

/* ------------------------------------------------------------------ */
/* sub_426B44 (0x426B44)                                               */
/* ------------------------------------------------------------------ */
_DWORD *__fastcall sub_426B44(_DWORD *a1, int a2)
{
  return sub_426A50(a1, *(_DWORD **)(a2 + 4), a2);
}

/* ------------------------------------------------------------------ */
/* sub_428E38 (0x428E38)                                               */
/* ------------------------------------------------------------------ */
int __fastcall sub_428E38(char a1, char *a2)
{
  while ( *a2 && a1 != *a2 )
    ++a2;
  return *a2;
}

/* ------------------------------------------------------------------ */
/* sobj_new (0x4274A4)                                                 */
/* ------------------------------------------------------------------ */
_DWORD *sobj_new(void)
{
  _DWORD *v1; // [sp+18h]

  v1 = (_DWORD *)malloc(24);
  if ( v1 )
  {
    memset(v1, 0, 24);
    v1[1] = (unsigned int)v1;
    *v1 = v1[1];
  }
  return v1;
}

/* ------------------------------------------------------------------ */
/* sobj_xstream_read (0x428F80)                                        */
/* ------------------------------------------------------------------ */
int __fastcall sobj_xstream_read(int a1, int a2, int a3, int a4)
{
  return sobj_xstream_read_esc(a1, (_DWORD *)a2, (char *)a3, (int *)a4, 92);
}

/* ------------------------------------------------------------------ */
/* sub_427070 (0x427070)                                               */
/* ------------------------------------------------------------------ */
int *__fastcall sub_427070(int *a1)
{
  BOOL i; // $v0
  int *result; // $v0
  int v4; // [sp+20h]

  for ( i = sub_426B04((_DWORD *)a1); !i; i = sub_426B04((_DWORD *)a1) )
  {
    v4 = *a1;
    sub_426B94(*a1);
    sobj_del(v4);
  }
  result = a1;
  a1[2] = 0;
  return result;
}

/* ------------------------------------------------------------------ */
/* sobj_get_length (0x42845C)                                          */
/* ------------------------------------------------------------------ */
int __fastcall sobj_get_length(int a1)
{
  if ( a1 )
    return *(_DWORD *)(a1 + 16);
  else
    return 0;
}

/* ------------------------------------------------------------------ */
/* sub_42761C (0x42761C)                                               */
/* ------------------------------------------------------------------ */
int __fastcall sub_42761C(int a1)
{
  if ( !a1 )
    return -1;
  if ( *(_DWORD *)(a1 + 20) )
  {
    *(_DWORD *)(a1 + 12) += 32;
    *(_DWORD *)(a1 + 20) = (unsigned int)realloc((void *)*(unsigned int *)(a1 + 20), *(_DWORD *)(a1 + 12) + 1);
  }
  else
  {
    *(_DWORD *)(a1 + 12) = 32;
    *(_DWORD *)(a1 + 20) = (unsigned int)malloc(*(_DWORD *)(a1 + 12) + 1);
  }
  if ( *(_DWORD *)(a1 + 20) )
    return 0;
  else
    return -1;
}

/* ------------------------------------------------------------------ */
/* sub_426C0C (0x426C0C)                                               */
/* ------------------------------------------------------------------ */
BOOL __fastcall sub_426C0C(char a1)
{
  return a1 == 32 || a1 == 9 || a1 == 10 || a1 == 13;
}

/* ------------------------------------------------------------------ */
/* xs_getc (0x42AF68)                                                  */
/* ------------------------------------------------------------------ */
int __fastcall xs_getc(int *a1)
{
  int v2; // $v0
  unsigned char *v3; // $v1
  int v4; // $v0
  unsigned char *v5; // $v1
  int v6; // $v0
  int v7; // [sp+18h]
  _DWORD *v9; // [sp+20h]
  _DWORD *v10; // [sp+24h]

  v7 = -1;
  if ( !a1 )
    return -1;
  if ( a1[132] )
  {
    return *((unsigned char *)a1 + --a1[132] + 16);
  }
  else
  {
    v2 = *a1;
    if ( *a1 == 2 )
    {
      if ( a1[2] < (unsigned int)a1[3] )
        return *(unsigned char *)(a1[1] + a1[2]++);
    }
    else if ( v2 == 3 )
    {
      if ( a1[2] <= 0 )
      {
        return -1;
      }
      else
      {
        v10 = (_DWORD *)a1[1];
        if ( v10[13] )
        {
          if ( v10[4] >= v10[6] )
          {
            v6 = _fgetc_unlocked((FILE *)v10);
          }
          else
          {
            v5 = (unsigned char *)v10[4];
            v6 = *v5;
            v10[4] = (unsigned int)(v5 + 1);
          }
        }
        else
        {
          v6 = fgetc((FILE *)v10);
        }
        v7 = v6;
        if ( v6 == -1 )
          a1[2] = 0;
        else
          --a1[2];
      }
    }
    else if ( v2 == 1 )
    {
      v9 = (_DWORD *)a1[1];
      if ( !v9[13] )
        return fgetc((FILE *)v9);
      if ( v9[4] >= v9[6] )
        return _fgetc_unlocked((FILE *)v9);
      v3 = (unsigned char *)v9[4];
      v4 = *v3;
      v9[4] = (unsigned int)(v3 + 1);
      return v4;
    }
    else
    {
      return -1;
    }
    return v7;
  }
}

/* ------------------------------------------------------------------ */
/* xs_ungetc (0x42B300)                                               */
/* ------------------------------------------------------------------ */
int __fastcall xs_ungetc(int a1, int a2)
{
  if ( !a2 )
    return -1;
  if ( a1 == -1 )
    return -1;
  if ( *(_DWORD *)(a2 + 528) >= 0x200u )
    return -1;
  *(_BYTE *)(a2 + (*(_DWORD *)(a2 + 528))++ + 16) = a1;
  return a1;
}

/* ------------------------------------------------------------------ */
/* sub_426A50 (0x426A50)                                               */
/* ------------------------------------------------------------------ */
_DWORD *__fastcall sub_426A50(_DWORD *a1, _DWORD *a2, int a3)
{
  _DWORD *result; // $v0

  *(_DWORD *)(a3 + 4) = (unsigned int)a1;
  *a1 = a3;
  a1[1] = (unsigned int)a2;
  result = a2;
  *a2 = (unsigned int)a1;
  return result;
}

/* ------------------------------------------------------------------ */
/* sobj_xstream_read_esc (0x428FD8)                                    */
/* ------------------------------------------------------------------ */
int __fastcall sobj_xstream_read_esc(int a1, _DWORD *a2, char *a3, int *a4, char a5)
{
  int v5; // $v0
  int v7; // [sp+18h]
  int v8; // [sp+1Ch]
  int v9; // [sp+20h]
  int v10; // [sp+24h]

  v7 = 0;
  v8 = 0;
  v9 = -1;
  while ( 1 )
  {
    v10 = xs_getc((int *)a1);
    if ( v10 == -1 )
      break;
    if ( !v10 )
    {
      v7 = 1;
      break;
    }
    if ( v9 >= 0 )
      goto LABEL_9;
    if ( v10 == 34 || v10 == 39 )
    {
      v9 = v10;
    }
    else
    {
      v9 = 0;
LABEL_9:
      if ( v9 )
      {
        if ( v8 )
        {
          switch ( v10 )
          {
            case 'r':
              v10 = 13;
              v5 = sobj_add_char(a2, 13);
              break;
            case 't':
              v10 = 9;
              break;
            case 'n':
              v10 = 10;
              v5 = sobj_add_char(a2, 10);
              break;
            default:
              v5 = sobj_add_char(a2, v10);
              break;
          }
          if ( v5 < 0 )
          {
            v7 = 1;
            break;
          }
          v8 = 0;
        }
        else if ( a5 && a5 == v10 )
        {
          v8 = 1;
        }
        else
        {
          if ( v10 == v9 )
          {
            a2[2] |= 1u;
            break;
          }
          if ( sobj_add_char(a2, v10) < 0 )
          {
            v7 = 1;
            break;
          }
        }
      }
      else
      {
        if ( v10 == 34 || v10 == 39 )
        {
          xs_ungetc(v10, a1);
          a2[2] &= ~1u;
          break;
        }
        if ( sub_426C0C(v10) || a3 && sub_428E38(v10, a3) )
        {
          a2[2] &= ~1u;
          break;
        }
        if ( sobj_add_char(a2, v10) < 0 )
        {
          v7 = 1;
          break;
        }
      }
    }
  }
  if ( a4 )
    *a4 = v9;
  if ( v7 )
    return 0;
  else
    return v10;
}

/* ------------------------------------------------------------------ */
/* sub_426B04 (0x426B04)                                               */
/* ------------------------------------------------------------------ */
BOOL __fastcall sub_426B04(_DWORD *a1)
{
  return *a1 == (unsigned int)a1;
}

/* ------------------------------------------------------------------ */
/* sub_426B94 (0x426B94)                                               */
/* ------------------------------------------------------------------ */
int __fastcall sub_426B94(int a1)
{
  int result; // $v0

  sub_426ABC(*(_DWORD **)(a1 + 4), *(_DWORD *)a1);
  *(_DWORD *)(a1 + 4) = 0;
  result = a1;
  *(_DWORD *)a1 = *(_DWORD *)(a1 + 4);
  return result;
}

/* ------------------------------------------------------------------ */
/* sub_426ABC (0x426ABC)                                               */
/* ------------------------------------------------------------------ */
_DWORD *__fastcall sub_426ABC(_DWORD *a1, int a2)
{
  _DWORD *result; // $v0

  *(_DWORD *)(a2 + 4) = (unsigned int)a1;
  result = a1;
  *a1 = a2;
  return result;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: _fgetc_unlocked */
int _fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}
