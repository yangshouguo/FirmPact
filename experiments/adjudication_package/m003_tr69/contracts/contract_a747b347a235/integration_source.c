#include <stdint.h>
/*
 * Reconstruction of the source-to-sink path
 *   cwmpFreeSoapMemory (0x431664)  ->  tc_printf (0x444918)  ->  vsprintf (0x58c418)
 *
 * Contract : contract_a747b347a235
 * Entry    : cwmpFreeSoapMemory
 * Sink     : vsprintf
 *
 * Bodies are reconstructed from the supplied IDA decompilation.  The MIPS o32
 * ABI was recovered from the accompanying disassembly where the decompiler
 * dropped call arguments (variadic callsites / missing arguments):
 *   - sub_42D4B8 -> tc_printf("The soapFaultPtr for free is NULL!\r\n")
 *   - tc_printf  -> sub_444894(&s[result])   ($a0 only; single argument)
 *   - sub_4315F4 -> ixmlDocument_free_new(a0) ($a0 passed through unchanged)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_a747b347a235/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int _DWORD;

/* ------------------------------------------------------------------------ */
/* Global storage referenced by the reconstructed path                      */
/* ------------------------------------------------------------------------ */

unsigned char dbg_cwmp;   /* 0x567ee5 : trace/debug enable flag               */
int os_free_mib;          /* free() counter incremented by os_free            */
int dword_5662D4;         /* 0x5662d4                                         */
int dword_5662D8;         /* 0x5662d8                                         */
int dword_5662DC;         /* 0x5662dc                                         */

/* ------------------------------------------------------------------------ */
/* Additional globals used by the reconstructed taint-closure callees       */
/* ------------------------------------------------------------------------ */

int os_malloc_mib;            /* malloc() counter incremented by os_malloc    */
_DWORD *xmlNodeStackHead;     /* XML node free stack head (ixmlNode_free)     */
_DWORD *dword_5662F0;         /* XML node free stack head (ixmlNode_free_new) */

/* ------------------------------------------------------------------------ */
/* Forward declarations of the reconstructed functions                       */
/* ------------------------------------------------------------------------ */

int cwmpFreeSoapMemory(_DWORD *a1);
int sub_42D4B8(_DWORD *a1);
int tc_printf(char *format, ...);
int sub_4315F4(int a1);
int sub_42DA94(int a1);
int sub_43162C(int a1);
void os_free(void *ptr);
int sub_42D424(_DWORD *a1);
int sub_444894(char *s);
void **ixmlDocument_free_new(void **a1);
void sub_42D9B8(_DWORD **a1);
void sub_42DA4C(void **a1);
_DWORD *ixmlDocument_free(_DWORD *a1);
void sub_42D380(int *a1);
int sub_42D8F4(int *a1);
void **ixmlNode_free_new(void **a1);
_DWORD *ixmlNode_free(_DWORD *a1);
int sub_42D878(void **a1, intptr_t a2);
void sub_43ADE8(void *a1);
void sub_43AD28(void **a1);
int cwmpPushXmlNodeStack(void *a1, _DWORD **a2);
int cwmpPopXmlNodeStack(_DWORD **a1, _DWORD **a2);
void *os_malloc(size_t a1);
int sub_42D748(void **a1, intptr_t a2,  void **a3);
int sub_42D540(void **a1);
int sub_42D5C4(void **a1);
int sub_42D648(void **a1);
int sub_42D6A8(void *a1);

/* link-only definition */
int cwmpRpcDispatch(int a1);

/* ------------------------------------------------------------------------ */
/* order 0 : 0x431664  cwmpFreeSoapMemory  (must_preserve)                  */
/* ------------------------------------------------------------------------ */

int cwmpFreeSoapMemory(_DWORD *a1)
{
  int v2;      /* $a0 */
  int v3;      /* $a0 */
  int result;  /* $v0 */
  int v5;      /* $a0 */
  _DWORD *v6;  /* $a0 */
  int v7;      /* $a0 */

  v2 = a1[2];
  if ( v2 )
  {
    result = sub_43162C(v2);
    a1[2] = 0;
  }
  v3 = a1[8];
  if ( v3 )
  {
    result = sub_42DA94(v3);
    a1[8] = 0;
  }
  v5 = a1[9];
  if ( v5 )
  {
    result = sub_42DA94(v5);
    a1[9] = 0;
  }
  v6 = (_DWORD *)a1[112];
  if ( v6 )
  {
    result = sub_42D4B8(v6);
    a1[112] = 0;
  }
  v7 = a1[3];
  if ( v7 )
  {
    result = sub_4315F4(v7);
    a1[3] = 0;
  }
  return result;
}

/* ------------------------------------------------------------------------ */
/* order 1 : 0x42d4b8  sub_42D4B8  (must_preserve)                          */
/*   variadic callsite (recovery_status=complete):                           */
/*     tc_printf("The soapFaultPtr for free is NULL!\r\n")                   */
/* ------------------------------------------------------------------------ */

int sub_42D4B8(_DWORD *a1)
{
  _DWORD *v2;  /* $a0 */

  if ( a1 )
  {
    v2 = (_DWORD *)a1[18];
    if ( v2 )
      sub_42D424(v2);
    dword_5662D4 = 0;
    dword_5662D8 = 0;
    dword_5662DC = 0;
    os_free(a1);
  }
  else
  {
    tc_printf("The soapFaultPtr for free is NULL!\r\n");
  }
  return 0;
}

/* ------------------------------------------------------------------------ */
/* order 2 : 0x444918  tc_printf  (must_preserve)                           */
/*   variadic entry point that forwards the va_list directly into vsprintf.  */
/*   The sub_444894() calls at 0x4449A4 / 0x4449B8 carry a single $a0        */
/*   argument (&s[result]); no argument is invented beyond the proven ABI.   */
/* ------------------------------------------------------------------------ */

int tc_printf(char *format, ...)
{
  int result;      /* $v0 */
  signed int v2;   /* $s2 */
  char v3;         /* $s0 */
  int v4;          /* $s3 */
  char *v5;        /* $s1 */
  int v6;          /* $v1 */
  char s[2564];    /* [sp+1Ch] [-A04h] BYREF */
  va_list arg;     /* [sp+A3Ch] [+1Ch] BYREF */

  va_start(arg, format);
  result = (unsigned char)dbg_cwmp;
  if ( dbg_cwmp )
  {
    vsprintf(s, format, arg);
    v2 = (signed int)strlen(s);
    result = 0;
    while ( 1 )
    {
      v4 = result + 64;
      v5 = &s[result + 64];
      v6 = v2 < 65;
      if ( v2 <= 0 )
        break;
      v2 -= 64;
      if ( v6 )
        return sub_444894(&s[result]);
      v3 = *v5;
      *v5 = 0;
      sub_444894(&s[result]);
      result = v4;
      *v5 = v3;
    }
  }
  return result;
}

/* ------------------------------------------------------------------------ */
/* order 4 : 0x4315f4  sub_4315F4  (must_preserve)                          */
/*   $a0 is passed through to ixmlDocument_free_new unchanged.               */
/* ------------------------------------------------------------------------ */

int sub_4315F4(int a1)
{
  if ( a1 )
    ixmlDocument_free_new((void **)a1);
  return 0;
}

/* ------------------------------------------------------------------------ */
/* order 5 : 0x42da94  sub_42DA94  (must_preserve)                          */
/* ------------------------------------------------------------------------ */

int sub_42DA94(int a1)
{
  if ( a1 )
  {
    sub_42DA4C((void **)a1);
    sub_42D9B8((_DWORD **)(a1 + 4));
    os_free((void *)a1);
  }
  return 0;
}

/* ------------------------------------------------------------------------ */
/* order 6 : 0x43162c  sub_43162C  (must_preserve)                          */
/* ------------------------------------------------------------------------ */

int sub_43162C(int a1)
{
  if ( a1 )
    ixmlDocument_free((_DWORD *)a1);
  return 0;
}

/* ------------------------------------------------------------------------ */
/* order 7 : 0x429cd0  os_free  (must_preserve)                             */
/* ------------------------------------------------------------------------ */

void os_free(void *ptr)
{
  if ( ptr )
  {
    ++os_free_mib;
    free(ptr);
  }
}

/* ------------------------------------------------------------------------ */
/* order 8 : 0x42d424  sub_42D424  (must_preserve)                          */
/* ------------------------------------------------------------------------ */

int sub_42D424(_DWORD *a1)
{
  void *v2;  /* $a0 */
  int v3;    /* $s0 */
  int v5;    /* [sp+18h] [-8h] BYREF */

  if ( a1 )
  {
    v2 = (void *)a1[1];
    if ( v2 )
    {
      os_free(v2);
      a1[1] = 0;
    }
    v3 = a1[2];
    while ( v3 )
    {
      v5 = v3;
      v3 = *(_DWORD *)(v3 + 16);
      sub_42D380(&v5);
    }
    os_free(a1);
  }
  return 0;
}

/* ------------------------------------------------------------------------ */
/* order 9 : 0x444894  sub_444894  (must_preserve)                          */
/* ------------------------------------------------------------------------ */

int sub_444894(char *s)
{
  FILE *v2;                     /* $v0 */
  FILE *v3;                     /* $s0 */
  int (*v4)(const char *);      /* $t9 */
  const char *v5;               /* $a0 */

  v2 = fopen("/proc/tc3162/dbg_msg", "w");
  v3 = v2;
  if ( v2 )
  {
    fputs(s, v2);
    v5 = (const char *)v3;
    v4 = (int (*)(const char *))&fclose;
  }
  else
  {
    v4 = (int (*)(const char *))&puts;
    v5 = "open /proc/tc3162/dbg_msg fail";
  }
  return v4(v5);
}

/* ------------------------------------------------------------------------ */
/* order 10 : 0x43be14  ixmlDocument_free_new  (must_preserve)              */
/* ------------------------------------------------------------------------ */

void **ixmlDocument_free_new(void **a1)
{
  void **result;  /* $v0 */

  if ( a1 )
    return ixmlNode_free_new(a1);
  return result;
}

/* ------------------------------------------------------------------------ */
/* order 11 : 0x42d9b8  sub_42D9B8  (must_preserve)                         */
/* ------------------------------------------------------------------------ */

void sub_42D9B8(_DWORD **a1)
{
  _DWORD *v1;  /* $s1 */
  int v3;      /* $dc */
  int v4;      /* $s0 */
  int v5[3];   /* [sp+18h] [-Ch] BYREF */

  v1 = *a1;
  v3 = (*a1 == 0);
  v5[0] = 0;
  if ( !v3 )
  {
    for ( v5[0] = v1[16]; v5[0]; v5[0] = v4 )
    {
      v4 = *(_DWORD *)(v5[0] + 24);
      sub_42D8F4(v5);
    }
    v1[16] = 0;
    os_free(v1);
  }
  *a1 = 0;
}

/* ------------------------------------------------------------------------ */
/* order 12 : 0x42da4c  sub_42DA4C  (must_preserve)                         */
/* ------------------------------------------------------------------------ */

void sub_42DA4C(void **a1)
{
  void *v2;  /* $a0 */

  v2 = *a1;
  if ( v2 )
    os_free(v2);
  *a1 = 0;
}

/* ------------------------------------------------------------------------ */
/* order 13 : 0x43bd08  ixmlDocument_free  (must_preserve)                  */
/* ------------------------------------------------------------------------ */

_DWORD *ixmlDocument_free(_DWORD *a1)
{
  _DWORD *result;  /* $v0 */

  if ( a1 )
    return ixmlNode_free(a1);
  return result;
}

/* ------------------------------------------------------------------------ */
/* order 14 : 0x42d380  sub_42D380  (must_preserve)                         */
/* ------------------------------------------------------------------------ */

void sub_42D380(int *a1)
{
  int v1;    /* $s0 */
  void *v3;  /* $a0 */
  void *v4;  /* $a0 */

  v1 = *a1;
  if ( *a1 )
  {
    if ( *(_DWORD *)v1 )
    {
      os_free(*(void **)v1);
      *(_DWORD *)v1 = 0;
    }
    v3 = *(void **)(v1 + 4);
    if ( v3 )
    {
      os_free(v3);
      *(_DWORD *)(v1 + 4) = 0;
    }
    v4 = *(void **)(v1 + 12);
    if ( v4 )
    {
      os_free(v4);
      *(_DWORD *)(v1 + 12) = 0;
    }
    os_free((void *)v1);
    *a1 = 0;
  }
}

/* ------------------------------------------------------------------------ */
/* order 15 : 0x42d8f4  sub_42D8F4  (must_preserve)                         */
/* ------------------------------------------------------------------------ */

int sub_42D8F4(int *a1)
{
  int v1;       /* $s0 */
  _DWORD *v3;   /* $a0 */
  void **v4;    /* $a0 */

  v1 = *a1;
  if ( *a1 )
  {
    if ( *(_DWORD *)v1 )
    {
      os_free(*(void **)v1);
      *(_DWORD *)v1 = 0;
    }
    v3 = *(_DWORD **)(v1 + 16);
    if ( v3 )
    {
      if ( *(_DWORD *)(v1 + 4) == 14 )
        sub_42D424(v3);
      else
        os_free(v3);
      *(_DWORD *)(v1 + 16) = 0;
    }
    v4 = *(void ***)(v1 + 20);
    if ( v4 )
    {
      sub_42D878(v4,  *(_DWORD *)(v1 + 4));
      *(_DWORD *)(v1 + 20) = 0;
    }
    os_free((void *)v1);
    *a1 = 0;
  }
  return 0;
}

/* ------------------------------------------------------------------------ */
/* must_define_functions : 0x439eec  cwmpRpcDispatch                        */
/*   link-only caller of the entry; does not carry sink dataflow, so a       */
/*   minimal linkable body is sufficient.                                    */
/* ------------------------------------------------------------------------ */

int cwmpRpcDispatch(int a1)
{
  (void)a1;
  return 0;
}


/* ------------------------------------------------------------------------ */
/* Taint-closure callees reconstructed from decompile (were extern stubs)   */
/* ------------------------------------------------------------------------ */

/* 0x43b5c0 : ixmlNode_free_new */
void **ixmlNode_free_new(void **a1)
{
  void **i;
  void **v2;
  void **v3;
  void **v4;
  int v5;
  void **result;
  void **v7;

  v7 = a1;
  dword_5662F0 = 0;
LABEL_13:
  result = v7;
  while ( result )
  {
    for ( i = v7; i; i = v7 )
    {
      cwmpPushXmlNodeStack(i, &dword_5662F0);
      v7 = (void **)v7[8];
    }
    while ( 1 )
    {
      v5 = (i != 0);
      result = v7;
      if ( v5 )
        break;
      if ( !dword_5662F0 )
        goto LABEL_13;
      cwmpPopXmlNodeStack((_DWORD **)&v7, &dword_5662F0);
      v2 = (void **)v7[11];
      v3 = (void **)v7[10];
      while ( v2 )
      {
        v4 = (void **)v2[10];
        sub_43AD28(v2);
        v2 = v4;
      }
      sub_43AD28(v7);
      if ( !dword_5662F0 )
        v3 = 0;
      v7 = v3;
      i = v3;
    }
  }
  return result;
}

/* 0x43b6b8 : ixmlNode_free */
_DWORD *ixmlNode_free(_DWORD *a1)
{
  _DWORD *i;
  _DWORD *v2;
  _DWORD *v3;
  _DWORD *v4;
  int v5;
  _DWORD *result;
  _DWORD *v7;

  v7 = a1;
  xmlNodeStackHead = 0;
LABEL_13:
  result = v7;
  while ( result )
  {
    for ( i = v7; i; i = v7 )
    {
      cwmpPushXmlNodeStack(i, &xmlNodeStackHead);
      v7 = (_DWORD *)v7[8];
    }
    while ( 1 )
    {
      v5 = (i != 0);
      result = v7;
      if ( v5 )
        break;
      if ( !xmlNodeStackHead )
        goto LABEL_13;
      cwmpPopXmlNodeStack(&v7, &xmlNodeStackHead);
      v2 = (_DWORD *)v7[11];
      v3 = (_DWORD *)v7[10];
      while ( v2 )
      {
        v4 = (_DWORD *)v2[10];
        sub_43ADE8(v2);
        v2 = v4;
      }
      sub_43ADE8(v7);
      if ( !xmlNodeStackHead )
        v3 = 0;
      v7 = v3;
      i = v3;
    }
  }
  return result;
}

/* 0x42d878 : sub_42D878 */
int sub_42D878(void **a1, intptr_t a2)
{
  void **v3;
  void *v5;

  v5 = 0;
  v3 = a1;
  if ( a1 )
  {
    do
    {
      sub_42D748(v3,  a2,  &v5);
      v3 = (void **)v5;
    }
    while ( v5 );
  }
  else
  {
    tc_printf("The parameter list for free is NULL!\r\n");
  }
  return 0;
}

/* 0x43ade8 : sub_43ADE8 */
void sub_43ADE8(void *a1)
{
  void *v2;
  void *v3;
  void *v4;
  void *v5;
  void *v6;

  if ( a1 )
  {
    v2 = *(void **)a1;
    if ( v2 )
      os_free(v2);
    v3 = (void *)*((_DWORD *)a1 + 1);
    if ( v3 )
      os_free(v3);
    v4 = (void *)*((_DWORD *)a1 + 3);
    if ( v4 )
      os_free(v4);
    v5 = (void *)*((_DWORD *)a1 + 4);
    if ( v5 )
      os_free(v5);
    v6 = (void *)*((_DWORD *)a1 + 5);
    if ( v6 )
      os_free(v6);
    if ( *((_DWORD *)a1 + 2) == 1 )
      os_free(*((void **)a1 + 13));
    os_free(a1);
  }
}

/* 0x43ad28 : sub_43AD28 */
void sub_43AD28(void **a1)
{
  void *v2;
  void *v3;
  void *v4;
  void *v5;
  void *v6;

  if ( a1 )
  {
    v2 = a1[0];
    if ( v2 )
      os_free(v2);
    v3 = a1[1];
    if ( v3 )
      os_free(v3);
    v4 = a1[3];
    if ( v4 )
      os_free(v4);
    v5 = a1[4];
    if ( v5 )
      os_free(v5);
    v6 = a1[5];
    if ( v6 )
      os_free(v6);
    os_free(a1);
  }
}

/* 0x43c13c : cwmpPushXmlNodeStack */
int cwmpPushXmlNodeStack(void *a1, _DWORD **a2)
{
  _DWORD *v4;
  _DWORD *v5;
  _DWORD *v7;

  if ( a1 )
  {
    v4 = (_DWORD *)os_malloc(8u);
    v5 = v4;
    if ( v4 )
    {
      v4[1] = 0;
      v7 = *a2;
      v5[0] = (_DWORD)a1;
      v5[1] = (_DWORD)v7;
      *a2 = v5;
      return 0;
    }
    sink_hook_printf("malloc XML Node stack node fails");
  }
  else
  {
    sink_hook_printf("The xml node for push into stack is NULL ");
  }
  return -1;
}

/* 0x43c0d0 : cwmpPopXmlNodeStack */
int cwmpPopXmlNodeStack(_DWORD **a1, _DWORD **a2)
{
  _DWORD *v2;

  if ( *a2 )
  {
    v2 = *a2;
    *a1 = (_DWORD *)v2[0];
    *a2 = (_DWORD *)v2[1];
    v2[1] = 0;
    os_free(v2);
    return 0;
  }
  puts("The device stack is NULL, pop stack fails!\r");
  return -1;
}

/* 0x42d748 : sub_42D748 */
int sub_42D748(void **a1, intptr_t a2,  void **a3)
{
  void (*v3)(char *);
  void *v5;
  void *v6;
  void *v7;

  v3 = (void (*)(char *))tc_printf;
  if ( a1 )
  {
    switch ( a2 )
    {
      case 2:
        v5 = a1[1];
        v6 = a1[0];
        *a3 = v5;
        if ( v6 )
        {
          os_free(v6);
          a1[0] = 0;
        }
        os_free(a1);
        return 0;
      case 3:
      case 4:
      case 5:
        v7 = a1[1];
        goto LABEL_14;
      case 6:
      case 7:
        v7 = a1[16];
        goto LABEL_14;
      case 8:
        *a3 = a1[2];
        sub_42D6A8(a1);
        return 0;
      case 9:
        *a3 = a1[2];
        sub_42D648(a1);
        return 0;
      case 10:
        *a3 = a1[3];
        sub_42D540(a1);
        return 0;
      case 11:
        *a3 = a1[3];
        sub_42D5C4(a1);
        return 0;
      case 12:
        v3 = (void (*)(char *))tc_printf;
        goto LABEL_16;
      case 13:
        v7 = a1[25];
LABEL_14:
        *a3 = v7;
        os_free(a1);
        break;
      default:
LABEL_16:
        v3("Error argument type!\r\n");
        break;
    }
  }
  else
  {
    tc_printf("\r\n[cwmpFreeParameter] curPara is NULL!");
  }
  return 0;
}

/* 0x429d58 : os_malloc */
void *os_malloc(size_t a1)
{
  void *v1;

  v1 = malloc(a1);
  if ( v1 )
    ++os_malloc_mib;
  else
    tc_printf("\r\nno enough  memory!");
  return v1;
}

/* 0x42d540 : sub_42D540 */
int sub_42D540(void **a1)
{
  void *v2;
  _DWORD *v3;
  void *v4;

  if ( a1 )
  {
    v2 = a1[0];
    if ( v2 )
      os_free(v2);
    v3 = (_DWORD *)a1[2];
    while ( 1 )
    {
      v4 = v3;
      if ( !v3 )
        break;
      v3 = (_DWORD *)v3[16];
      os_free(v4);
    }
    os_free(a1);
  }
  return 0;
}

/* 0x42d5c4 : sub_42D5C4 */
int sub_42D5C4(void **a1)
{
  void *v2;
  _DWORD *v3;
  void *v4;

  if ( a1 )
  {
    v2 = a1[0];
    if ( v2 )
      os_free(v2);
    v3 = (_DWORD *)a1[2];
    while ( 1 )
    {
      v4 = v3;
      if ( !v3 )
        break;
      v3 = (_DWORD *)v3[16];
      os_free(v4);
    }
    os_free(a1);
  }
  return 0;
}

/* 0x42d648 : sub_42D648 */
int sub_42D648(void **a1)
{
  void *v2;

  if ( a1 )
  {
    v2 = a1[0];
    if ( v2 )
    {
      os_free(v2);
      a1[0] = 0;
    }
    os_free(a1);
  }
  return 0;
}

/* 0x42d6a8 : sub_42D6A8 */
int sub_42D6A8(void *a1)
{
  void *v2;
  int v3;
  void *v4;

  if ( a1 )
  {
    v2 = *(void **)a1;
    if ( v2 )
    {
      os_free(v2);
      *(_DWORD *)a1 = 0;
    }
    v3 = *((_DWORD *)a1 + 1);
    if ( v3 )
    {
      v4 = *(void **)(v3 + 4);
      if ( v4 )
      {
        os_free(v4);
        *(_DWORD *)(*((_DWORD *)a1 + 1) + 4) = 0;
      }
      os_free(*((void **)a1 + 1));
      *((_DWORD *)a1 + 1) = 0;
    }
    os_free(a1);
  }
  return 0;
}
