/*
 * Reconstruction for contract_83f28dca5153
 * entry_function : sub_41E89C (0x41e89c)
 * sink_function  : sub_41CA40 (0x41ca40)
 *
 * Source-to-sink path (MIPS o32, AF_UNIX xmldb request/response):
 *   sub_41E89C -> sub_41E790 -> sub_41E65C -> xmldbc_get_wb
 *        -> sub_41CA40 (connect sink), sub_41CB38 (send), sub_41D11C (recv)
 *   sub_41E65C -> sub_41E574 (debug tracing) -> xmldbc_get_wb
 *
 * Bodies are reconstructed from the supplied IDA decompilation and the
 * authoritative caller-side disassembly windows. Library calls live in the
 * global offset table in the original image; they are expressed here as the
 * standard libc/socket entry points.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>

/* ---- forward declarations ------------------------------------------- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_83f28dca5153/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41CA40(const char *a1);
int sub_41CB38(int fd, short a2, int a3, const void *a4, unsigned short a5);
unsigned int sub_41D11C(unsigned int fd, int a2, unsigned int a3);
int xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5);
int sub_41E574(int a1, const char *a2, const char *a3, const char *a4);
int sub_41E65C(const char *a1, void *a2);
int sub_41E790(const char *a1);
int sub_41E89C(char *format, int a2);

/* ---- 0x41e89c : entry ----------------------------------------------- */
int sub_41E89C(char *format, int a2)
{
  char s[256]; /* [sp+18h] [-100h] BYREF */

  memset(s, 0, sizeof(s));
  sprintf(s, format, a2);
  return sub_41E790(s);
}

/* ---- 0x41e790 ------------------------------------------------------- */
int sub_41E790(const char *a1)
{
  char s[260]; /* [sp+18h] [-104h] BYREF */

  memset(s, 0, 0x100u);
  sub_41E65C(a1, s);
  return atol(s);
}

/* ---- 0x41e65c ------------------------------------------------------- */
int sub_41E65C(const char *a1, void *a2)
{
  memset(a2, 0, 0x100u);
  xmldbc_get_wb(0, 0, a1, (int)a2, 0x100u);
  return sub_41E574(1, "Get", a1, (const char *)a2);
}

/* ---- 0x41e574 ------------------------------------------------------- */
int sub_41E574(int a1, const char *a2, const char *a3, const char *a4)
{
  int result; /* $v0 */
  char s[256]; /* [sp+20h] [-100h] BYREF */

  memset(s, 0, sizeof(s));
  xmldbc_get_wb(0, 0, "/runtime/snmp/debug", (int)s, 0x100u);
  result = atol(s);
  if ( (a1 & result) != 0 )
    return printf("action:%s       node:%s     value:%s\n", a2, a3, a4);
  return result;
}

/* ---- 0x41d33c : xmldbc_get_wb --------------------------------------- */
int xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5)
{
  int v8;     /* $s1 : connected fd */
  int v9;     /* $s0 : result */
  int16_t v10; /* $v0 : strlen(a3) truncated to 16 bits */

  v8 = sub_41CA40(a1);
  v9 = -1;
  if ( v8 >= 0 )
  {
    v10 = strlen(a3);
    v9 = -1;
    if ( sub_41CB38(v8, 1, a2, a3, v10 + 1) >= 0 )
    {
      sub_41D11C(v8, a4, a5);
      v9 = 0;
    }
    close(v8);
  }
  return v9;
}

/* ---- 0x41ca40 : sink (AF_UNIX connect) ------------------------------ */
int sub_41CA40(const char *a1)
{
  int v2;          /* $v0 */
  int v3;          /* $s0 */
  bool v4;         /* dc */
  int result;      /* $v0 */
  struct sockaddr_un addr; /* [sp+18h] [-74h] BYREF : 2-byte family + 108-byte path */

  v2 = socket(1, 2, 0); /* AF_UNIX, SOCK_STREAM, 0 */
  v3 = v2;
  if ( v2 < 0 )
    return -1;
  fcntl(v2, 2, 1); /* F_SETFL, O_NONBLOCK-ish raw value from original */
  if ( !a1 )
    a1 = "/var/run/xmldb_sock";
  addr.sun_family = 1; /* AF_UNIX */
  snprintf(addr.sun_path, 0x6Cu, "%s", a1);
  v4 = sink_hook_connect(v3, (struct sockaddr *)&addr, 0x6Eu) >= 0;
  result = v3;
  if ( !v4 )
  {
    close(v3);
    return -1;
  }
  return result;
}

/* ---- 0x41cb38 : framed send ---------------------------------------- */
int sub_41CB38(int fd, short a2, int a3, const void *a4, unsigned short a5)
{
  ssize_t v7; /* $v0 */
  int v8;     /* $v1 */
  ssize_t v9; /* $v0 */

  /* 12-byte on-wire header: two 16-bit fields then a 32-bit field, followed
   * by four further header bytes; matches the original 0xC-byte send window. */
  struct {
    unsigned short f0; /* was buf[0] @ sp+18h */
    unsigned short f1; /* was buf[1] @ sp+1Ah */
    int f2;            /* was v12    @ sp+1Ch */
    int f3;            /* trailing 4 bytes of the 0xC window */
  } buf;

  buf.f0 = a2;
  buf.f2 = a3;
  buf.f1 = a5;
  v7 = send(fd, &buf, 0xCu, 0x4000);
  v8 = -1;
  if ( v7 > 0 )
  {
    v9 = send(fd, a4, a5, 0x4000);
    v8 = 0;
    if ( v9 <= 0 )
      return -1;
  }
  return v8;
}

/* ---- 0x41d11c : framed receive (select + read loop) ----------------- */
unsigned int sub_41D11C(unsigned int fd, int a2, unsigned int a3)
{
  unsigned int v7; /* $s5 : bytes accumulated */
  int v9;      /* $s3 : nfds = fd + 1 */
  ssize_t v12; /* $v0 : read() result */
  fd_set readfds; /* [sp+20h] [-88h] BYREF */

  v7 = 0;
  v9 = fd + 1;
  while ( 1 )
  {
    FD_ZERO(&readfds);
    FD_SET((int)fd, &readfds);
    if ( select(v9, &readfds, 0, 0, 0) < 0 )
      continue;
    if ( !FD_ISSET((int)fd, &readfds) )
      continue;
    v12 = read(fd, (void *)(a2 + v7), a3 - v7);
    if ( v12 <= 0 )
      break;
    v7 += v12;
    if ( !*(unsigned char *)(a2 + v7 - 1) )
      break;
    if ( a3 >= v7 )
      break;
  }
  return v7;
}
