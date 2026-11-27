/*
 * Reconstruction of the source-to-sink path
 *   sub_40F7F8 (entry) -> sub_40F6B4 -> lxmldbc_system -> system (sink)
 * for contract_808bc1c2d86f (m005_cgibin,  mips_o32).
 *
 * Target ABI: MIPS o32 (a0..a3 + stack); every function below is reproduced
 * from its IDA decompilation with the original control flow, branch order,
 * fallthrough, loops, cleanup paths and ABI-visible call arguments preserved.
 *
 * Data symbols recovered from the export artifacts:
 *   - 0x423B54  "REMOTE_ADDR"          (the argument of getenv(), rendered by
 *                                       IDA as the struct-typed symbol
 *                                       `stream._chain`)
 *   - 0x426600  base64 decode table    (IDA symbol aRstuvwxyzAbcde, 80 entries
 *                                       indexed by input char - 43, i.e. '+'..'z')
 *   - 0x43AE98  system                 (external / PLT import, "export-type:
 *                                       disassembly-fallback", ".extern system")
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* IDA primitive types used by the decompiler output. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_808bc1c2d86f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_808bc1c2d86f/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
typedef unsigned char _BYTE;
typedef uint32_t      _DWORD;
typedef uint16_t      _WORD;

/* IDA low-byte accessor used in base64decode. */
#define LOBYTE(x) (*((_BYTE *)&(x)))

/* ------------------------------------------------------------------ */
/* Symbols defined in this translation unit                            */
/* ------------------------------------------------------------------ */
int *sub_40F6B4(int a1, const char *a2);
int lxmldbc_system(char *format, ...);
int sub_40F63C(intptr_t a1,  const char *a2);
int sub_40F290(int a1, const char *a2, const char *a3, const char *a4, const char *a5);
_BYTE *base64decode(unsigned char *a1, intptr_t a2,  int *a3);
ssize_t usock_send(int a1,  const void *a2,  size_t a3,  int a4);
void usock_close(int *ptr);
int *usock_open(intptr_t a1,  const char *a2);
_DWORD *ixmlDocument_getElementsByTagName(intptr_t a1,  const char *a2);
int ixmlNodeList_item(_DWORD *a1, uintptr_t a2);
int ixmlNode_getFirstChild(intptr_t a1);
void ixmlNode_getElementsByTagName(intptr_t a1,  const char *a2,  _DWORD **a3);
void ixmlNodeList_init(_DWORD *a1);
int ixmlNodeList_addToNodeList(_DWORD **a1, intptr_t a2);
void sub_41C9F4(int a1, const char *a2, _DWORD **a3);
int ixmlNode_getNodeValue(intptr_t a1);
int sub_40F7F8(const char *a1,  const char *a2, intptr_t a3);

/* ------------------------------------------------------------------ */
/* Symbols resolved outside this translation unit                      */
/* ------------------------------------------------------------------ */
/* system() is the sink; it is an external import (0x43AE98: ".extern system"). */
/* libc imports (malloc/free/strlen/strcmp/printf/sprintf/vsnprintf/etc.)
 * are resolved by the C runtime and are not part of this slice.      */

/* ------------------------------------------------------------------ */
/* Read-only data                                                      */
/* ------------------------------------------------------------------ */
/* base64 decode table, address 0x426600.  Indexed by (input_char - 0x2b),
 * valid range [0x2b, 0x7b).  A stored value of 0x24 ('$') marks a stop/
 * padding character, 0 marks an invalid character; otherwise the 6-bit
 * value is (stored - 62). */
static const unsigned char aRstuvwxyzAbcde[81] =
    "|$$$}rstuvwxyz{$$$$$$$>?@ABCDEFGHIJKLMNOPQRSTUVW$$$$$$XYZ[\\]^_`abcdefghijklmnopq";

/* ------------------------------------------------------------------ */
/* 0x41aa2c  base64decode                                              */
/* ------------------------------------------------------------------ */
_BYTE *base64decode(unsigned char *a1, intptr_t a2,  int *a3)
{
  unsigned char *v3; // $s0
  _BYTE *v5; // $v0
  int *v6; // $a2
  unsigned char *v7; // $a1
  int v8; // $v1
  int v9; // $v1
  int v10; // $t4
  bool v11; // dc
  char v12; // $v1
  int v13; // $a3
  char *v14; // $a0
  int v15; // $v1
  char v16; // $t5
  unsigned int v17; // $v1
  char v18; // $a0
  int v19; // $v1
  char v20; // [sp+18h] [-10h] BYREF
  unsigned char v21; // [sp+19h] [-Fh]
  unsigned char v22; // [sp+1Ah] [-Eh]
  char v23; // [sp+1Bh] [-Dh] BYREF
  int v24; // [sp+20h] [-8h]
  int *v25; // [sp+24h] [-4h]

  v3 = a1;
  if ( !a1 || !a2 )
  {
    *a3 = 0;
    return 0;
  }
  v24 = a2;
  v25 = a3;
  v5 = malloc(3 * a2 / 4 + 4);
  v6 = v25;
  v7 = &v3[v24];
  *v25 = (int)v5;
LABEL_18:
  v15 = v7 < v3;
LABEL_19:
  v14 = &v20;
  if ( !v15 )
  {
    v13 = 0;
    while ( 1 )
    {
      v8 = *v3++;
      if ( (unsigned char)(v8 - 43) >= 0x50u )
        break;
      v9 = (unsigned char)aRstuvwxyzAbcde[v8 - 43];
      v10 = v7 < v3;
      if ( v9 )
      {
        v11 = v9 == 36;
        LOBYTE(v9) = v9 - 61;
        if ( v11 )
          break;
        v9 = (unsigned char)v9;
      }
LABEL_10:
      if ( v10 )
      {
        *v14 = 0;
LABEL_14:
        if ( v14 == &v23 || (++v14, v7 < v3) )
        {
          v15 = v7 < v3;
          if ( v13 )
          {
            v16 = 16 * v21;
            v17 = v22;
            *v5 = (4 * v20) | (v21 >> 4);
            v18 = ((_BYTE)v17 << 6) | v23;
            v5[1] = v16 | (v17 >> 2);
            v5[2] = v18;
            v5 += v13 - 1;
            goto LABEL_18;
          }
          goto LABEL_19;
        }
      }
      else
      {
        v11 = v9 == 0;
        v12 = v9 - 1;
        if ( !v11 )
        {
          ++v13;
          *v14 = v12;
          goto LABEL_14;
        }
      }
    }
    v9 = 0;
    v10 = v7 < v3;
    goto LABEL_10;
  }
  v19 = *v6;
  *v5 = 0;
  return &v5[-v19];
}

/* ------------------------------------------------------------------ */
/* 0x41950c  usock_send (struct layout: fd @+0,  is_bound @+4,            */
/*           sockaddr @+2 ints,  is_reply @+120,  reply sockaddr @+118)   */
/* ------------------------------------------------------------------ */
ssize_t usock_send(int a1,  const void *a2,  size_t a3, intptr_t a4)
{
  ssize_t result; // $v0

  if ( !*(_DWORD *)(a1 + 4) )
    return send(*(_DWORD *)a1, a2, a3, a4);
  result = -1;
  if ( *(_BYTE *)(a1 + 120) )
    return sendto(*(_DWORD *)a1, a2, a3, a4, (const struct sockaddr *)(a1 + 118), 0x6Eu);
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x419580  usock_close                                               */
/* ------------------------------------------------------------------ */
void usock_close(int *ptr)
{
  int v2; // $a0
  const char *v3; // $v0

  v2 = *ptr;
  if ( v2 > 0 )
    close(v2);
  v3 = (char *)ptr + 10;
  if ( !ptr[1] )
    v3 = (const char *)(ptr + 30);
  unlink(v3);
  free(ptr);
}

/* ------------------------------------------------------------------ */
/* 0x4195f0  usock_open                                                */
/* ------------------------------------------------------------------ */
int *usock_open(intptr_t a1,  const char *a2)
{
  int *v4; // $v0
  int *v5; // $s0
  int *v6; // $s1
  int v7; // $v0
  int *result; // $v0
  bool v9; // dc
  const char *v10; // $a0

  if ( a2 )
  {
    v4 = (int *)malloc(0xE4u);
    v5 = v4;
    v6 = v4;
    if ( v4 )
    {
      memset(v4, 0, 0xE4u);
      v7 = socket(1, 1, 0);
      *v5 = v7;
      if ( v7 >= 0 )
      {
        *((_WORD *)v5 + 4) = 1;
        snprintf((char *)v5 + 10, 0x6Cu, "%s", a2);
        if ( a1 )
        {
          unlink((const char *)v5 + 10);
          if ( bind(*v5, (const struct sockaddr *)(v5 + 2), 0x6Eu) >= 0 )
          {
            result = v5;
            v5[1] = 1;
            return result;
          }
        }
        else
        {
          *((_WORD *)v5 + 59) = 1;
          snprintf((char *)v5 + 120, 0x6Cu, "%s_reply", a2);
          unlink((const char *)v5 + 120);
          if ( bind(*v5, (const struct sockaddr *)((char *)v5 + 118), 0x6Eu) >= 0 )
          {
            v9 = connect(*v5, (const struct sockaddr *)(v5 + 2), 0x6Eu) < 0;
            result = v5;
            if ( !v9 )
            {
              v5[1] = 0;
              return result;
            }
          }
        }
      }
    }
  }
  else
  {
    v6 = 0;
  }
  if ( *v6 > 0 )
  {
    close(*v6);
    v10 = (const char *)(v6 + 30);
    if ( a1 )
      v10 = (char *)v6 + 10;
    unlink(v10);
  }
  free(v6);
  return 0;
}

/* ------------------------------------------------------------------ */
/* 0x4201d0  ixmlNodeList_item                                         */
/* ------------------------------------------------------------------ */
int ixmlNodeList_item(_DWORD *a1, uintptr_t a2)
{
  _DWORD *v3; // $v0
  unsigned int i; // $v1
  unsigned int v5; // $v0

  if ( !a1 )
    return 0;
  v3 = a1;
  for ( i = 0; ; ++i )
  {
    v3 = (_DWORD *)v3[1];
    if ( !v3 )
      break;
  }
  if ( i < a2 )
    return 0;
  if ( a2 )
  {
    v5 = 0;
    do
    {
      ++v5;
      a1 = (_DWORD *)a1[1];
    }
    while ( v5 < a2 && a1 );
  }
  return *a1;
}

/* ------------------------------------------------------------------ */
/* 0x41b9e4  ixmlNode_getFirstChild                                    */
/* ------------------------------------------------------------------ */
int ixmlNode_getFirstChild(intptr_t a1)
{
  if ( a1 )
    return *(_DWORD *)(a1 + 32);
  else
    return 0;
}

/* ------------------------------------------------------------------ */
/* 0x41caf0  ixmlNode_getElementsByTagName                             */
/* ------------------------------------------------------------------ */
void ixmlNode_getElementsByTagName(intptr_t a1,  const char *a2,  _DWORD **a3)
{
  int v5; // $v0
  int v6; // $v0
  _DWORD **v7; // [sp+18h] [-Ch]
  _DWORD **v8; // [sp+18h] [-Ch]

  if ( a1 )
  {
    if ( *(_WORD *)(a1 + 10) == 1 )
    {
      v7 = a3;
      v5 = strcmp(a2, *(const char **)a1);
      a3 = v7;
      if ( !v5 || (v6 = strcmp(a2, "*"), a3 = v7, !v6) )
      {
        v8 = a3;
        ixmlNodeList_addToNodeList(a3,  a1);
        a3 = v8;
      }
    }
    sub_41C9F4(*(_DWORD *)(a1 + 32), a2, a3);
  }
  else
  {
    sub_41C9F4(0, a2, a3);
  }
}

/* ------------------------------------------------------------------ */
/* 0x4202b4  ixmlNodeList_init                                         */
/* ------------------------------------------------------------------ */
void ixmlNodeList_init(_DWORD *a1)
{
  a1[1] = 0;
  *a1 = 0;
}

/* ------------------------------------------------------------------ */
/* 0x4202c0  ixmlNodeList_addToNodeList                                */
/* ------------------------------------------------------------------ */
int ixmlNodeList_addToNodeList(_DWORD **a1, intptr_t a2)
{
  _DWORD *v3; // $v0
  _DWORD *v4; // $s0
  int *v5; // $v0
  int *v6; // $v1
  int result; // $v0
  _DWORD *v8; // $v0
  int v9; // [sp+18h] [-8h]
  int v10; // [sp+18h] [-8h]

  if ( !a2 )
    return 106;
  v3 = *a1;
  if ( !*a1 )
  {
    v10 = a2;
    v8 = malloc(8u);
    *a1 = v8;
    if ( !v8 )
      return 102;
    ixmlNodeList_init(v8);
    v3 = *a1;
    a2 = v10;
  }
  if ( *v3 )
  {
    do
    {
      v4 = v3;
      v3 = (_DWORD *)v3[1];
    }
    while ( v3 );
    v9 = a2;
    v5 = (int *)malloc(8u);
    v6 = v5;
    if ( v5 )
    {
      v4[1] = (_DWORD)v5;
      result = 0;
      *v6 = v9;
      v6[1] = 0;
      return result;
    }
    return 102;
  }
  *v3 = a2;
  return 0;
}

/* ------------------------------------------------------------------ */
/* 0x41c9f4  sub_41C9F4 (recursive element traversal)                  */
/* ------------------------------------------------------------------ */
void sub_41C9F4(int a1, const char *a2, _DWORD **a3)
{
  int i; // $s0

  for ( i = a1; i; i = *(_DWORD *)(i + 40) )
  {
    while ( *(_WORD *)(i + 10) != 1 )
    {
      sub_41C9F4(*(_DWORD *)(i + 32), a2, a3);
      i = *(_DWORD *)(i + 40);
      if ( !i )
        return;
    }
    if ( !strcmp(a2, *(const char **)i) || !strcmp(a2, "*") )
      ixmlNodeList_addToNodeList(a3, i);
    sub_41C9F4(*(_DWORD *)(i + 32), a2, a3);
  }
}

/* ------------------------------------------------------------------ */
/* 0x42170c  ixmlDocument_getElementsByTagName                         */
/* ------------------------------------------------------------------ */
_DWORD *ixmlDocument_getElementsByTagName(intptr_t a1,  const char *a2)
{
  _DWORD *v3[3]; // [sp+18h] [-Ch] BYREF

  if ( !a1 || !a2 )
    return 0;
  v3[0] = 0;
  ixmlNode_getElementsByTagName(a1,  a2,  v3);
  return v3[0];
}

/* ------------------------------------------------------------------ */
/* 0x40f63c  sub_40F63C                                                */
/* ------------------------------------------------------------------ */
int sub_40F63C(intptr_t a1,  const char *a2)
{
  _DWORD *ElementsByTagName; // $a0
  int v3; // $v0
  int FirstChild; // $v0

  ElementsByTagName = (_DWORD *)ixmlDocument_getElementsByTagName(a1,  a2);
  if ( !ElementsByTagName )
    return 0;
  v3 = ixmlNodeList_item(ElementsByTagName,  0);
  if ( !v3 )
    return 0;
  FirstChild = ixmlNode_getFirstChild(v3);
  return ixmlNode_getNodeValue(FirstChild);
}

/* ------------------------------------------------------------------ */
/* 0x415e34  lxmldbc_system  (callsite of the sink, variadic)          */
/* 0x40f6b4 / 0x40f6f0 / recovery_status=complete:                    */
/*   lxmldbc_system("/etc/scripts/wps.sh %s > /dev/console", a2)       */
/*   a0 = format (constant 0x423...), a1 = a2 (input)                  */
/* ------------------------------------------------------------------ */
int lxmldbc_system(char *format, ...)
{
  char s[1028]; // [sp+1Ch] [-404h] BYREF
  va_list arg; // [sp+42Ch] [+Ch] BYREF

  va_start(arg, format);
  vsnprintf(s, 0x400u, format, arg);
  return sink_hook_system(s);
}

/* ------------------------------------------------------------------ */
/* 0x40f290  sub_40F290 (HTTP/UPnP response writer)                    */
/* ------------------------------------------------------------------ */
int sub_40F290(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
  int v9; // $v0
  int v10; // $s3
  char *v11; // $a0
  int v12; // $v0
  int v13; // $v0
  char s[4100]; // [sp+28h] [-1004h] BYREF

  if ( a1 == 200 )
  {
    puts("HTTP/1.1 200 OK\r");
    v9 = sprintf(
           s,
           "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.or"
           "g/soap/encoding/\">\n"
           "<s:Body>\n");
    v10 = v9;
    if ( a4 )
    {
      v11 = &s[v9];
      if ( a5 )
        v12 = sprintf(v11, "<u:%sResponse xmlns:u=\"%s\"><%s>%s</%s></u:%sResponse>\n", a2, a3, a4, a5, a4, a2);
      else
        v12 = sprintf(v11, "<u:%sResponse xmlns:u=\"%s\"><%s/></u:%sResponse>\n", a2, a3, a4, a2);
    }
    else
    {
      v12 = sprintf(&s[v9], "<u:%sResponse xmlns:u=\"%s\" />\n", a2, a3);
    }
    v13 = v12 + v10 + sprintf(&s[v12 + v10], "</s:Body>\n</s:Envelope>\r\n\r\n");
  }
  else
  {
    puts("HTTP/1.1 500 Internal Server Error\r");
    v13 = sprintf(
            s,
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/ s:encodingStyle=\"http://schemas.xmlsoap.org"
            "/soap/encoding/\">\n"
            "\t<s:Body>\n"
            "\t\t<s:Fault>\n"
            "\t\t\t<faultcode>s:Client</faultcode>\n"
            "\t\t\t<faultstring>UPnPError</faultstring>\n"
            "\t\t\t<detail>\n"
            "\t\t\t\t<UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">\n"
            "\t\t\t\t\t<errorCode>%d</errorCode>\n"
            "\t\t\t\t\t<errorDescription>%s</errorDescription>\n"
            "\t\t\t\t</UPnPError>\n"
            "\t\t\t</detail>\n"
            "\t\t</s:Fault>\n"
            "\t</s:Body>\n"
            "</s:Envelope>\r\n"
            "\r\n",
            a1,
            "Action Failed");
  }
  printf("Content-Type: text/xml;\r\nContent-Length: %d\r\nEXT:\r\n\r\n", v13);
  return printf(s);
}

/* ------------------------------------------------------------------ */
/* 0x40f6b4  sub_40F6B4                                                */
/* ------------------------------------------------------------------ */
int *sub_40F6B4(int a1, const char *a2)
{
  int v3; // $s2
  int *v4; // $s0
  int *result; // $v0
  size_t v6; // $v0
  int v7; // $s1
  int *v8; // $s0

  if ( a2 )
  {
    lxmldbc_system("/etc/scripts/wps.sh %s > /dev/console", a2);
    v3 = 0;
    while ( 1 )
    {
      ++v3;
      v4 = usock_open(0,  "/var/run/wps_mc_usock");
      if ( v4 )
        break;
      sleep(1u);
      result = 0;
      if ( v3 == 5 )
        return result;
    }
    v6 = strlen(a2);
    usock_send((int)v4,  a2,  v6 + 1,  0);
    usock_close(v4);
  }
  v7 = 0;
  do
  {
    ++v7;
    v8 = usock_open(0,  "/var/run/wps_inbupnpdev_usocket");
    if ( v8 )
      break;
    sleep(1u);
  }
  while ( v7 != 10 );
  return v8;
}

/* ------------------------------------------------------------------ */
/* 0x40f7f8  sub_40F7F8 (entry)                                        */
/* ------------------------------------------------------------------ */
int sub_40F7F8(const char *a1,  const char *a2, intptr_t a3)
{
  char *v6; // $v0
  const char *v7; // $v0
  unsigned char *v8; // $s0
  size_t v9; // $v0
  _BYTE *v10; // $s3
  int *v11; // $s0
  void *src; // [sp+20h] [-80Ch] BYREF
  struct in_addr inp; // [sp+24h] [-808h] BYREF
  _BYTE s[2052]; // [sp+28h] [-804h] BYREF

  memset(s, 0, 0x800u);
  src = 0;
  v6 = firmfuzz_getenv("REMOTE_ADDR");
  inet_aton(v6, &inp);
  v7 = (const char *)sub_40F63C(a3,  "NewMessage");
  v8 = (unsigned char *)v7;
  if ( v7 && (v9 = strlen(v7), (v10 = base64decode(v8, v9, (int *)&src)) != 0) )
  {
    v11 = sub_40F6B4(5, "upnp:ssr");
    if ( v11 )
    {
      s[0] = 3;
      memcpy(&s[1], &inp, 4u);
      memcpy(&s[5], src, (size_t)v10);
      free(src);
      src = 0;
      usock_send((int)v11,  s,  (size_t)(v10 + 5),  0x4000);
    }
  }
  else
  {
    v11 = 0;
  }
  sub_40F290(200, a1, a2, 0, 0);
  if ( src )
    free(src);
  if ( v11 )
    usock_close(v11);
  return 0;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: ixmlNode_getNodeValue */
int ixmlNode_getNodeValue(intptr_t a1)
{
 if ( a1 )
 return *(unsigned int *)(a1 + 4);
 else
 return 0;
}
