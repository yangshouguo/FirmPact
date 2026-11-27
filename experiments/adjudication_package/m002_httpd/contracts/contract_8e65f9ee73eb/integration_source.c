/*
 * Reconstruction for contract_8e65f9ee73eb
 * entry: sub_420660   sink: sub_41CB38
 *
 * Source-to-sink path (taint closure, all must_preserve):
 *   sub_420660  -> sub_41FDF8 -> sub_41E574  -> xmldbc_get_wb -> {sub_41CA40, sub_41CB38, sub_41D11C}
 *   sub_420660  -> sub_41FDF8 -> xmldbc_set  -> sub_41CBDC -> {sub_41CA40, sub_41CB38}
 *
 * Reconstructed from the inlined IDA decompilation of each function; the
 * disassembly windows were consulted only to resolve ABI / argument-count
 * questions at the flagged variadic callsites.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>

/* ---- forward declarations -------------------------------------------- */

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_8e65f9ee73eb/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int  sub_41CA40(const char *a1);
int  sub_41CB38(int fd, int16_t a2, int a3, const void *a4, uint16_t a5);
int  sub_41CBDC(const char *a1, int16_t a2, int a3, const void *a4, uint16_t a5);
unsigned int sub_41D11C(unsigned int fd, int a2, unsigned int a3);
int  xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5);
int  xmldbc_set(const char *a1, int a2, const char *a3, const char *a4);
int  sub_41E574(int a1, const char *a2, const char *a3, const char *a4);
int  sub_41FDF8(const char *a1, const char *a2);
int  sub_420660(char *format, const char *a2, int a3);

/* ---------------------------------------------------------------------- */
/* 0x41CA40 : open a connected AF_UNIX datagram socket to the xml db node */
/* ---------------------------------------------------------------------- */
int sub_41CA40(const char *a1)
{
  int v2;                     /* $v0 */
  int v3;                     /* $s0 */
  bool v4;                    /* dc  */
  int result;                 /* $v0 */
  struct sockaddr addr;       /* [sp+18h] [-74h] BYREF */

  v2 = socket(1, 2, 0);
  v3 = v2;
  if ( v2 < 0 )
    return -1;
  fcntl(v2, 2, 1);
  if ( !a1 )
    a1 = "/var/run/xmldb_sock";
  addr.sa_family = 1;
  snprintf(addr.sa_data, 0x6Cu, "%s", a1);
  v4 = sink_hook_connect(v3, &addr, 0x6Eu) >= 0;
  result = v3;
  if ( !v4 )
  {
    close(v3);
    return -1;
  }
  return result;
}

/* ---------------------------------------------------------------------- */
/* 0x41CB38 : SINK. Emit the 12-byte xml-rpc header then the payload.     */
/* ---------------------------------------------------------------------- */
int sub_41CB38(int fd, int16_t a2, int a3, const void *a4, uint16_t a5)
{
  ssize_t v7;                 /* $v0 */
  int v8;                     /* $v1 */
  ssize_t v9;                 /* $v0 */
  unsigned short buf[2];      /* [sp+18h] [-10h] BYREF */
  int v12;                    /* [sp+1Ch] [-Ch] */

  buf[0] = a2;
  v12 = a3;
  buf[1] = a5;
  v7 = send(fd, buf, 0xCu, 0x4000);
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

/* ---------------------------------------------------------------------- */
/* 0x41CBDC : one-shot request/response over the xml db socket.           */
/* ---------------------------------------------------------------------- */
int sub_41CBDC(const char *a1, int16_t a2, int a3, const void *a4, uint16_t a5)
{
  int v8;                     /* $s1 */
  int v9;                     /* $s0 */
  unsigned char buf[8];       /* [sp+20h] [-10h] BYREF */
  int v12;                    /* [sp+28h] [-8h] */

  v8 = sub_41CA40(a1);
  v9 = -1;
  if ( v8 >= 0 )
  {
    v9 = -1;
    if ( sub_41CB38(v8, a2, a3, a4, a5) >= 0 )
    {
      read(v8, buf, 0xCu);
      v9 = v12;
    }
    close(v8);
  }
  return v9;
}

/* ---------------------------------------------------------------------- */
/* 0x41D11C : blocking length-delimited read of the xml db reply.         */
/* ---------------------------------------------------------------------- */
unsigned int sub_41D11C(unsigned int fd, int a2, unsigned int a3)
{
  int v6;                     /* $s4 */
  unsigned int v7;            /* $s5 */
  unsigned int *v8;           /* $s1 */
  int v9;                     /* $s3 */
  unsigned int *p_readfds;    /* $v0 */
  bool v11;                   /* dc  */
  ssize_t v12;                /* $v0 */
  fd_set readfds;             /* [sp+20h] [-88h] BYREF */
  int v15;                    /* [sp+A0h] [-8h] BYREF */
  unsigned int v16;           /* [sp+A4h] [-4h] */

  v6 = 1 << fd;
  v7 = 0;
  v15 = (int)(intptr_t)&v15;
  v16 = 4 * (fd >> 5);
  v8 = (unsigned int *)&readfds + (v16 >> 2);
  v9 = fd + 1;
  p_readfds = (unsigned int *)&readfds;
  while ( 1 )
  {
    do
    {
      *p_readfds = 0;
      p_readfds++;
    }
    while ( p_readfds != (unsigned int *)&v15 );
    *v8 |= v6;
    v11 = select(v9, &readfds, 0, 0, 0) < 0;
    p_readfds = (unsigned int *)&readfds;
    if ( !v11 )
    {
      p_readfds = (unsigned int *)&readfds;
      if ( (v6 & *v8) != 0 )
      {
        v12 = read(fd, (void *)(intptr_t)(a2 + v7), a3 - v7);
        if ( v12 <= 0 )
          break;
        v7 += v12;
        if ( !*(unsigned char *)(intptr_t)(a2 + v7 - 1) )
          break;
        p_readfds = (unsigned int *)&readfds;
        if ( a3 >= v7 )
          break;
      }
    }
  }
  return v7;
}

/* ---------------------------------------------------------------------- */
/* 0x41D33C : query a node value from the xml db.                         */
/* ---------------------------------------------------------------------- */
int xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5)
{
  int v8;                     /* $s1 */
  int v9;                     /* $s0 */
  int16_t v10;                /* $v0 */

  v8 = sub_41CA40(a1);
  v9 = -1;
  if ( v8 >= 0 )
  {
    v10 = strlen(a3);
    v9 = -1;
    if ( sub_41CB38(v8, 1, a2, a3, v10 + 1) >= 0 )
    {
      /* callsite to sub_41D11C(v8, a4, a5): 3 args, matches callee arity.
       * The "4" reported by the assembly heuristic is not confirmed by the
       * callee body, so no extra argument is invented here. */
      sub_41D11C(v8, a4, a5);
      v9 = 0;
    }
    close(v8);
  }
  return v9;
}

/* ---------------------------------------------------------------------- */
/* 0x41D078 : write "node value" into the xml db.                         */
/* ---------------------------------------------------------------------- */
int xmldbc_set(const char *a1, int a2, const char *a3, const char *a4)
{
  int16_t v6;                 /* $v0 */
  char s[512];                /* [sp+20h] [-200h] BYREF */

  snprintf(s, 0x1FFu, "%s %s", a3, a4);
  s[511] = 0;
  v6 = strlen(s);
  return sub_41CBDC(a1, 2, a2, s, v6 + 1);
}

/* ---------------------------------------------------------------------- */
/* 0x41E574 : debug-gated action logger; result feeds later dispatch.     */
/* ---------------------------------------------------------------------- */
int sub_41E574(int a1, const char *a2, const char *a3, const char *a4)
{
  int result;                 /* $v0 */
  char s[256];                /* [sp+20h] [-100h] BYREF */

  memset(s, 0, sizeof(s));
  xmldbc_get_wb(0, 0, "/runtime/snmp/debug", (int)(intptr_t)s, 0x100u);
  result = atol(s);
  if ( (a1 & result) != 0 )
    return printf("action:%s       node:%s     value:%s\n", a2, a3, a4);
  return result;
}

/* ---------------------------------------------------------------------- */
/* 0x41FDF8 : intermediate "Set" dispatcher.                              */
/* ---------------------------------------------------------------------- */
int sub_41FDF8(const char *a1, const char *a2)
{
  /* callsite sub_41E574(1, "Set", a1, a2): 4 args, matches callee arity
   * and the assembly window (a0..a3 all set). */
  sub_41E574(1, "Set", a1, a2);
  /* callsite xmldbc_set(0, 0, a1, a2): 4 args, matches callee arity. */
  return xmldbc_set(0, 0, a1, a2);
}

/* ---------------------------------------------------------------------- */
/* 0x420660 : ENTRY. Format a message and forward it to the dispatcher.   */
/* ---------------------------------------------------------------------- */
int sub_420660(char *format, const char *a2, int a3)
{
  char s[260];                /* [sp+18h] [-104h] BYREF */

  memset(s, 0, 0x100u);
  sprintf(s, format, a3);
  /* Callsite sub_41FDF8(s, a2): the delay slot sets only $a1; $a2 carries
   * the stale sprintf argument. sub_41FDF8's body reads exactly two
   * arguments (a0, a1), so the assembly-side count of 3 does not prove a
   * third argument. Left as 2 args rather than inventing one. */
  return sub_41FDF8(s, a2);
}
