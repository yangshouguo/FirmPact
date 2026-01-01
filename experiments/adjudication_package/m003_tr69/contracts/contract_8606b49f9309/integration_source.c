/*
 * Reconstructed source-to-sink path for contract contract_8606b49f9309
 *
 *   sub_4D8F2C (0x4D8F2C)
 *     -> RebuildHostTable (0x49E774)
 *          -> tc_printf (0x444918)
 *               -> vsprintf (0x58C418)   <-- sink
 *
 * Reconstructed from the IDA decompilation plus the MIPS o32 disassembly of
 * the FirmFuzz m003_tr69 firmware image.  The target is 32-bit MIPS (o32), so
 * the decompiler's pointer/integer punning (e.g. storing a char* into a
 * _DWORD slot, or casting a pointer to int) is preserved verbatim even though
 * it is width-mismatched on a 64-bit host; this keeps the recovered dataflow
 * identical to the original binary.
 *
 * vsprintf() is the libc sink reached through the tc_printf() variadic
 * forwarder; its prototype is supplied by <stdio.h> and it resolves at link
 * time (the disassembly export is `.extern vsprintf`).
 */

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

/*
 * The decompiler emits 32-bit pointer/integer punning that is exact for the
 * MIPS o32 target.  On hosts where such conversions are diagnosed (GCC >= 14
 * promotes several of them to errors by default) we keep the recovered code
 * verbatim and silence only those width dialect diagnostics.
 */
#if defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wint-conversion"
#pragma GCC diagnostic ignored "-Wincompatible-pointer-types"
#pragma GCC diagnostic ignored "-Wpointer-to-int-cast"
#pragma GCC diagnostic ignored "-Wint-to-pointer-cast"
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif

typedef unsigned int _DWORD;
typedef int          _BOOL4;
typedef unsigned char _BYTE;

/* ------------------------------------------------------------------ */
/* Global storage used by the path (definitions; 32-bit firmware image) */
/* ------------------------------------------------------------------ */
unsigned char   byte_567F01;        /* 0x567F01 : last observed br0 host count */
unsigned char   byte_53C785;        /* 0x53C785 : cwmp notify flag             */
unsigned char   dbg_cwmp;           /* cwmp debug printing enable              */
unsigned char   inform_task_start;  /* 0x567F00 : inform task running          */
int             dword_58BC6C;       /* pending device-tree root (rpc data)     */
int             dword_566320;       /* device stack head (used by cwmpNodeFree)*/
_DWORD          HostIndex[64];      /* host sub-tree template table            */
pthread_mutex_t value_change_lock;  /* value_change_lock                       */
static unsigned int os_free_mib;    /* os_free instrumentation counter         */
static unsigned int os_malloc_mib;  /* os_malloc instrumentation counter       */

/* ------------------------------------------------------------------ */
/* External firmware functions (bodies live elsewhere in the image)     */
/* ------------------------------------------------------------------ */
int      tcdbg_printf(char *format, ...);
int      cwmpNodeAppendChild(int a1, _DWORD *a2);
void    *sub_445FE0(const char *a1, int a2, char a3, _DWORD *a4);
int      tcapi_get(const char *a1, const char *a2, void *a3);
void    *os_malloc(unsigned int size);
void     os_free(void *ptr);
int      sub_440854(int a1, int a2);
int      sub_4408E4(int a1, _DWORD *a2, _DWORD *a3);

/* ------------------------------------------------------------------ */
/* Forward declarations of the reconstructed path functions            */
/* ------------------------------------------------------------------ */
int     sub_4D8F2C(void);
int     RebuildHostTable(void);
int     tc_printf(char *format, ...);
int     cwmpGetNotifyFlag(void);
int     cwmpSearchDeviceNodeByName(char *a1, int a2, _DWORD *a3);
int     cwmpFreeDeviceTable(int a1);
int     cwmpInitHostSubTree(int a1);
int     sub_444894(char *s);
int     sub_42FBEC(char **a1, char *a2);
_DWORD *cwmpNodeFree(_DWORD *a1);
int     RegisterDynNodeFromIndex(int a1, _DWORD *a2, int a3);
void    sub_440A10(void *ptr);
int     sub_440A30(_DWORD *a1, int **a2);
int     sub_440A9C(int a1, int *a2);
_DWORD *RegisterNodeFromTable(int a1, int a2);

/* ================================================================== */
/* Entry function                                                       */
/* ================================================================== */
int sub_4D8F2C(void)
{
  FILE *v0;            // $s1
  int v1;              // $s0
  int result;          // $v0
  char s[260];         // [sp+18h] [-104h] BYREF

  memset(s, 0, 0x100u);
  v0 = fopen("/proc/net/arp", "r");
  if ( !v0 )
    return tcdbg_printf("\nlanHostStatsCheck: open /proc/net/arp failed!\n");
  v1 = 0;
  while ( fgets(s, 256, v0) )
  {
    if ( strstr(s, "br0") )
      v1 = (uint8_t)(v1 + 1);
  }
  fclose(v0);
  result = (uint8_t)byte_567F01;
  if ( (uint8_t)byte_567F01 != v1 )
  {
    byte_567F01 = v1;
    result = cwmpGetNotifyFlag();
    if ( result )
      return RebuildHostTable();
  }
  return result;
}

/* ================================================================== */
/* sub_4D8F2C -> RebuildHostTable                                       */
/* ================================================================== */
int RebuildHostTable(void)
{
  int v1;              // [sp+18h] [+18h]
  char inited;         // [sp+1Fh] [+1Fh]
  _DWORD v3;           // [sp+28h] [+28h] BYREF

  v3 = 0;
  if ( !dword_58BC6C )
    return -1;
  pthread_mutex_lock(&value_change_lock);
  if ( inform_task_start == 1 )
  {
    pthread_mutex_unlock(&value_change_lock);
    return -1;
  }
  else
  {
    v1 = dword_58BC6C;
    dword_58BC6C = 0;
    pthread_mutex_unlock(&value_change_lock);
    cwmpSearchDeviceNodeByName("InternetGatewayDevice.LANDevice.1.Hosts.Host", v1, &v3);
    if ( v3 )
    {
      cwmpFreeDeviceTable(v3);
      inited = cwmpInitHostSubTree(v3);
      pthread_mutex_lock(&value_change_lock);
      dword_58BC6C = v1;
      pthread_mutex_unlock(&value_change_lock);
      return inited;
    }
    else
    {
      tc_printf("\r\nRebuildHostTable:hostDevNode == NULL");
      return -1;
    }
  }
}

/* ================================================================== */
/* Variadic forwarder that reaches the vsprintf() sink                  */
/* ================================================================== */
int tc_printf(char *format, ...)
{
  int result;          // $v0
  signed int v2;       // $s2
  char v3;             // $s0
  int v4;              // $s3
  char *v5;            // $s1
  _BOOL4 v6;           // $v1
  char s[2564];        // [sp+1Ch] [-A04h] BYREF
  va_list arg;         // [sp+A3Ch] [+1Ch] BYREF

  va_start(arg, format);
  result = (uint8_t)dbg_cwmp;
  if ( dbg_cwmp )
  {
    vsprintf(s, format, arg);
    v2 = strlen(s);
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

/* ================================================================== */
/* taint-closure callees                                               */
/* ================================================================== */
int cwmpGetNotifyFlag(void)
{
  return (uint8_t)byte_53C785;
}

int cwmpSearchDeviceNodeByName(char *a1, int a2, _DWORD *a3)
{
  char *v6;            // $a0
  int result;          // $v0
  char *v8;            // $s3
  int v9;              // $s2
  char *v10;           // $s0
  char *v11;           // $a1
  int v12;             // $s0
  int i;               // $s1
  char *v14;           // [sp+18h] [-28Ch] BYREF
  char v15[648];       // [sp+1Ch] [-288h] BYREF

  if ( a2 )
  {
    if ( a1 )
    {
      if ( strcmp(a1, ".") )
      {
        v8 = v15;
        v14 = a1;
        v9 = 0;
        v10 = v15;
        while ( 1 )
        {
          v11 = v10;
          v10 += 40;
          if ( !*v14 )
            break;
          result = -1;
          if ( v9 == 16 )
            return result;
          if ( sub_42FBEC(&v14, v11) == -1 )
            return -1;
          ++v9;
        }
        v12 = a2;
        for ( i = 0; i < v9 && v12; ++i )
        {
          while ( strcmp((const char *)v12, v8) )
          {
            v12 = *(_DWORD *)(v12 + 64);
            if ( !v12 )
              goto LABEL_23;
          }
          if ( i != v9 - 1 )
            v12 = *(_DWORD *)(v12 + 52);
          v8 += 40;
        }
LABEL_23:
        *a3 = v12;
        return 0;
      }
      v6 = "The requst parameter name is .\r\n";
    }
    else
    {
      v6 = "The requst parameter name is NULL\r\n";
    }
    tc_printf(v6);
    *a3 = a2;
    return 0;
  }
  tc_printf("The device root is NULL\r\n");
  return -1;
}

int cwmpFreeDeviceTable(int a1)
{
  int result;          // $v0

  result = a1;
  if ( a1 )
  {
    result = *(_DWORD *)(a1 + 52);
    if ( result )
    {
      cwmpNodeFree(*(_DWORD *)(a1 + 52));
      result = a1;
      *(_DWORD *)(a1 + 52) = 0;
    }
  }
  return result;
}

int cwmpInitHostSubTree(int a1)
{
  int v2;              // [sp+18h] [+18h]
  _DWORD v3[6];        // [sp+20h] [+20h] BYREF

  memset(v3, 0, 20);
  tcapi_get("LanHost", "LeaseNum", v3);
  v2 = atoi((const char *)v3);
  return RegisterDynNodeFromIndex(a1, HostIndex, v2);
}

int sub_444894(char *s)
{
  FILE *v2;                              // $v0
  FILE *v3;                              // $s0
  int (*v4)(const char *);               // $t9
  const char *v5;                        // $a0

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

int sub_42FBEC(char **a1, char *a2)
{
  int v4;              // $a0
  int i;               // $v0
  int v6;              // $v1
  char *v7;            // $a2
  char *v8;            // $v1
  char s[40];          // [sp+18h] [-28h] BYREF

  memset(s, 0, sizeof(s));
  v4 = 0;
  for ( i = **a1; ; i = v8[1] )
  {
    v7 = &s[v4];
    if ( !i )
      break;
    if ( i == 46 )
    {
      s[v4] = 0;
      strcpy(a2, s);
      v6 = 0;
      ++*a1;
      return v6;
    }
    v8 = *a1;
    ++v4;
    *v7 = i;
    *a1 = v8 + 1;
    if ( v4 == 39 )
      return -1;
  }
  v6 = 0;
  if ( s[0] )
  {
    s[v4] = 0;
    strcpy(a2, s);
    return 0;
  }
  return v6;
}

_DWORD *cwmpNodeFree(_DWORD *a1)
{
  int v1;              // $v0
  int v2;              // $v1
  int v3;              // $v0
  _DWORD *v4;          // $s0
  bool v5;             // dc
  _DWORD *result;      // $v0
  _DWORD *v7;          // $s2
  _DWORD *v8;          // [sp+30h] [+14h] BYREF

  v8 = a1;
  if ( a1 )
  {
    v1 = a1[15];
    if ( v1 )
      *(_DWORD *)(v1 + 64) = 0;
    v2 = a1[14];
    if ( v2 && *(_DWORD **)(v2 + 52) == a1 )
      *(_DWORD *)(v2 + 52) = 0;
  }
  dword_566320 = 0;
  while ( 1 )
  {
    result = v8;
    if ( !v8 )
      return result;
    v7 = (_DWORD *)v8[16];
LABEL_17:
    while ( 1 )
    {
      v5 = result != 0;
      v3 = (int)v8;
      if ( !v5 )
        break;
      while ( v3 )
      {
        sub_440A9C(v3, &dword_566320);
        v8 = (_DWORD *)v8[13];
        v3 = (int)v8;
      }
      while ( 1 )
      {
        v5 = v3 != 0;
        result = v8;
        if ( v5 )
          break;
        if ( !dword_566320 )
        {
          result = v8;
          goto LABEL_17;
        }
        sub_440A30(&v8, (int **)&dword_566320);
        v4 = (_DWORD *)v8[16];
        sub_440A10(v8);
        if ( !dword_566320 )
          v4 = 0;
        v8 = v4;
        v3 = (int)v4;
      }
    }
    v8 = v7;
  }
}

int RegisterDynNodeFromIndex(int a1, _DWORD *a2, int a3)
{
  int i;               // [sp+1Ch] [+1Ch]
  char v5[16];         // [sp+20h] [+20h] BYREF

  memset(v5, 0, 0xAu);
  if ( a1 )
  {
    if ( a2 )
    {
      if ( a3 >= 0 )
      {
        for ( i = 0; i < a3; ++i )
        {
          sprintf(v5, "%d", i + 1);
          *a2 = v5;
          if ( !RegisterNodeFromTable(a1, (int)a2) )
          {
            tc_printf(" ==>RegisterDynNodeFromIndex(): call RegisterNodeFromTable fail.\n");
            return -1;
          }
        }
        return 0;
      }
      else
      {
        tc_printf(" ==>RegisterDynNodeFromIndex(): NUM should not be smaller than 0.\n");
        return -1;
      }
    }
    else
    {
      tc_printf(" ==>RegisterDynNodeFromIndex(): pNodeStruct should not be NULL.\n");
      return -1;
    }
  }
  else
  {
    tc_printf(" ==>RegisterDynNodeFromIndex(): deviceNode should not be NULL.\n");
    return -1;
  }
}

void sub_440A10(void *ptr)
{
  if ( ptr )
    os_free(ptr);
}

int sub_440A30(_DWORD *a1, int **a2)
{
  int *v2;             // $a2
  int v3;              // $v1

  v2 = *a2;
  if ( *a2 )
  {
    v3 = *v2;
    *a2 = (int *)v2[1];
    *a1 = v3;
    v2[1] = 0;
    os_free(v2);
    return 0;
  }
  else
  {
    tc_printf("The device stack is NULL, pop stack fails!\r\n");
    return -1;
  }
}

int sub_440A9C(int a1, int *a2)
{
  int v4;              // $a0
  _DWORD *v5;          // $v0
  _DWORD *v6;          // $v1
  int v7;              // $v0

  if ( a1 )
  {
    v5 = os_malloc(8u);
    v6 = v5;
    if ( v5 )
    {
      v5[1] = 0;
      v7 = *a2;
      *v6 = a1;
      v4 = 0;
      v6[1] = v7;
      *a2 = (int)v6;
    }
    else
    {
      tc_printf("malloc device stack node fails");
      return 9004;
    }
  }
  else
  {
    tc_printf("The device node for push into stack is NULL ");
    return -1;
  }
  return v4;
}

_DWORD *RegisterNodeFromTable(int a1, int a2)
{
  _DWORD *v3;          // [sp+18h] [+18h]
  _DWORD *v4;          // [sp+18h] [+18h]
  const char **v7;     // [sp+34h] [+34h]

  v7 = (const char **)a2;
  if ( !a2 )
  {
    tc_printf("RegisterNodeFromTable: Input parameter Invalid, we will return\n");
    return 0;
  }
  if ( !a1 )
  {
    if ( !*(_DWORD *)a2 )
    {
      tc_printf("RegisterNodeFromTable: Top Tree Node is NULL\n");
      return 0;
    }
    v3 = sub_445FE0(*(const char **)a2, *(_DWORD *)(a2 + 4), *(_DWORD *)(a2 + 8), *(_DWORD **)(a2 + 12));
    if ( !v3 )
    {
      tc_printf("RegisterNodeFromTable: temp is NULL, we will not register node [%s]\n", *v7);
      return 0;
    }
    if ( (unsigned int)v7[1] <= 1 )
    {
      if ( v7[4] && !RegisterNodeFromTable(v3, v7[4]) )
      {
        tc_printf("RegisterNodeFromTable: ObjectR Node Failed, we will not register node [%s]\n", *v7);
LABEL_17:
        cwmpNodeFree(v3);
        return 0;
      }
      if ( v7[3] && *((_DWORD *)v7[3] + 6) && (*((int (*)(_DWORD *))v7[3] + 6))(v3) )
      {
        tc_printf(
          "RegisterNodeFromTable: Object Node Dynamic Function executeFailed, we will not register node [%s]\n",
          *v7);
        goto LABEL_17;
      }
    }
    return v3;
  }
  while ( 1 )
  {
    if ( !v7 || !*v7 )
      return (_DWORD *)a1;
    v4 = sub_445FE0(*v7, (int)v7[1], (char)v7[2], v7[3]);
    if ( !v4 )
    {
      tc_printf("RegisterNodeFromTable: temp is NULL, we will not register node [%s]\n", *v7);
      goto LABEL_32;
    }
    cwmpNodeAppendChild(a1, v4);
    if ( (unsigned int)v7[1] <= 1 )
    {
      if ( v7[3] && *((_DWORD *)v7[3] + 6) && (*((int (*)(_DWORD *))v7[3] + 6))(v4) )
      {
        tc_printf(
          "RegisterNodeFromTable: Object Node Dynamic Function executeFailed, we will not register node [%s]\n",
          *v7);
        goto LABEL_32;
      }
      if ( v7[4] && !RegisterNodeFromTable(v4, v7[4]) )
        break;
    }
    v7 += 5;
  }
  tc_printf("RegisterNodeFromTable: ObjectR Node Failed, we will not register node [%s]\n", *v7);
LABEL_32:
  cwmpNodeFree(*(_DWORD **)(a1 + 52));
  *(_DWORD *)(a1 + 52) = 0;
  return 0;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: os_free, os_malloc, tcdbg_printf */
void os_free(void *ptr)
{
  if ( ptr )
  {
    ++os_free_mib;
    free(ptr);
  }
}

void *os_malloc(unsigned int a1)
{
  void *v1; // $s0

  v1 = malloc(a1);
  if ( v1 )
    ++os_malloc_mib;
  else
    tc_printf("\r\nno enough  memory!");
  return v1;
}

/* tcapi_get is an imported TR-069 tcapi-layer API; no body is exported in the
 * image, so a link-only body is provided below. */

int tcdbg_printf(char *fmt, ...)
{
  int r;
  va_list ap;

  va_start(ap, fmt);
  r = vprintf(fmt, ap);
  va_end(ap);
  return r;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: tcapi_get */
int tcapi_get(const char *key, const char *field, void *out)
{
  (void)key;
  (void)field;
  (void)out;
  return 0;
}

/* ================================================================== */
/* Reconstructed link-only helpers referenced by the on-path functions */
/* ================================================================== */
int cwmpNodeAppendChild(int a1, _DWORD *a2)
{
  int v4;              // $v1
  int i;               // $v0

  if ( !a1 || !a2 || sub_440854((int)a2, a1) == 1 )
    return 0;
  if ( a2[14] == a1 )
    sub_4408E4(a1, a2, 0);
  v4 = *(_DWORD *)(a1 + 52);
  a2[14] = a1;
  if ( v4 )
  {
    for ( i = *(_DWORD *)(v4 + 64); i; i = *(_DWORD *)(i + 64) )
      v4 = i;
    a2[15] = v4;
    *(_DWORD *)(v4 + 64) = a2;
  }
  else
  {
    *(_DWORD *)(a1 + 52) = a2;
  }
  return 1;
}

int sub_440854(int a1, int a2)
{
  int result;          // $v0

  while ( a1 )
  {
    result = 0;
    if ( !a2 )
      return result;
    result = 1;
    if ( *(_DWORD *)(a2 + 56) == a1 )
      return result;
    result = sub_440854(*(_DWORD *)(a1 + 52), a2);
    if ( result )
      return result;
    a1 = *(_DWORD *)(a1 + 64);
  }
  return 0;
}

int sub_4408E4(int a1, _DWORD *a2, _DWORD *a3)
{
  int result;          // $v0
  int v4;              // $a3
  int v5;              // $v1
  int v6;              // $v1

  result = 0;
  if ( a1 )
  {
    if ( a2 )
    {
      v4 = a2[14];
      if ( v4 == a1 )
      {
        v5 = a2[15];
        if ( v5 )
          *(_DWORD *)(v5 + 64) = a2[16];
        if ( *(_DWORD **)(v4 + 52) == a2 )
          *(_DWORD *)(v4 + 52) = a2[16];
        v6 = a2[16];
        if ( v6 )
          *(_DWORD *)(v6 + 60) = a2[15];
        a2[16] = 0;
        a2[15] = 0;
        a2[14] = 0;
        result = 1;
        if ( a3 )
          *a3 = a2;
      }
    }
  }
  return result;
}

void *sub_445FE0(const char *a1, int a2, char a3, _DWORD *a4)
{
  void *s;             // [sp+18h] [+18h]
  void *v6;            // [sp+20h] [+20h]

  if ( a1 )
  {
    s = os_malloc(0x5Cu);
    if ( s )
    {
      memset(s, 0, 0x5Cu);
      if ( strlen(a1) < 0x28 )
      {
        strcpy((char *)s, a1);
        *((_BYTE *)s + 40) = a3;
        if ( a2 )
        {
          if ( !a4 )
          {
            tc_printf("DeviceNodeAlloc:Node Type is not Object ReadOnly But NodeFunc ptr is NULL \n");
            os_free(s);
            return 0;
          }
          *((_DWORD *)s + 21) = *a4;
          *((_DWORD *)s + 22) = a4[1];
          *((_DWORD *)s + 17) = a4[2];
          *((_DWORD *)s + 19) = a4[4];
          *((_DWORD *)s + 18) = a4[3];
          *((_DWORD *)s + 20) = a4[5];
        }
        switch ( a2 )
        {
          case 0:
            *((_DWORD *)s + 11) = 1;
            *((_BYTE *)s + 48) = 0;
            goto LABEL_26;
          case 1:
            *((_DWORD *)s + 11) = 1;
            *((_BYTE *)s + 48) = 1;
            goto LABEL_26;
          case 2:
            *((_DWORD *)s + 11) = 2;
            *((_BYTE *)s + 48) = 1;
            goto LABEL_26;
          case 3:
            *((_DWORD *)s + 11) = 2;
            *((_BYTE *)s + 48) = 0;
            goto LABEL_26;
          case 4:
            *((_DWORD *)s + 11) = 5;
            *((_BYTE *)s + 48) = 1;
            goto LABEL_26;
          case 5:
            *((_DWORD *)s + 11) = 5;
            *((_BYTE *)s + 48) = 0;
            goto LABEL_26;
          case 6:
            *((_DWORD *)s + 11) = 4;
            *((_BYTE *)s + 48) = 1;
            goto LABEL_26;
          case 7:
            *((_DWORD *)s + 11) = 4;
            *((_BYTE *)s + 48) = 0;
            goto LABEL_26;
          case 8:
            *((_DWORD *)s + 11) = 3;
            *((_BYTE *)s + 48) = 1;
            goto LABEL_26;
          case 9:
            *((_DWORD *)s + 11) = 3;
            *((_BYTE *)s + 48) = 0;
            goto LABEL_26;
          case 10:
            *((_DWORD *)s + 11) = 6;
            *((_BYTE *)s + 48) = 1;
            goto LABEL_26;
          case 11:
            *((_DWORD *)s + 11) = 6;
            *((_BYTE *)s + 48) = 0;
            goto LABEL_26;
          case 12:
            *((_DWORD *)s + 11) = 7;
            *((_BYTE *)s + 48) = 1;
            goto LABEL_26;
          case 13:
            *((_DWORD *)s + 11) = 7;
            *((_BYTE *)s + 48) = 0;
LABEL_26:
            v6 = s;
            break;
          default:
            tc_printf("DeviceNodeAlloc: Enter default case, we will not register node [%s]\n", a1);
            os_free(s);
            v6 = 0;
            break;
        }
      }
      else
      {
        tc_printf("DeviceNodeAlloc: Node name length greater than %d \n", 39);
        os_free(s);
        return 0;
      }
    }
    else
    {
      tc_printf("malloc fail in DeviceNodeAllocObjectW!\n");
      return 0;
    }
  }
  else
  {
    tc_printf("DeviceNodeAlloc: Node name ptr or nodeFunc ptr is NULL \n");
    return 0;
  }
  return v6;
}
