/*
 * Agent 4 reconstruction (generate mode)
 * contract_id : contract_58488b2ece06
 * entry       : sub_41FD64   (0x41fd64)
 * sink        : sub_41CB38   (0x41cb38)
 *
 * Reconstructed source-to-sink path:
 *   sub_41FD64 -> sub_41FC08 -> sub_41E574 -> xmldbc_get_wb -> sub_41CB38
 * Taint-closure bodies also reconstructed in place:
 *   xmldbc_set (0x41d078), sub_41CA40 (0x41ca40),
 *   sub_41D11C (0x41d11c), sub_41CBDC (0x41cbdc)
 *
 * Control flow, data flow, buffer sizes/lifetimes, error/cleanup paths and
 * sink-argument construction are preserved from the IDA decompilation.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>

/* ---- forward declarations (intra-slice call graph) ---- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_58488b2ece06/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41FD64(char *format, int a2, int a3);
int sub_41FC08(const char *a1, int a2);
int sub_41E574(int a1, const char *a2, const char *a3, const char *a4);
int xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5);
int sub_41CB38(int fd, short a2, int a3, const void *a4, unsigned short a5);
int xmldbc_set(const char *a1, int a2, const char *a3, const char *a4);
int sub_41CA40(const char *a1);
unsigned int sub_41D11C(unsigned int fd, int a2, unsigned int a3);
int sub_41CBDC(const char *a1, short a2, int a3, const void *a4, unsigned short a5);

/* ------------------------------------------------------------------ */
/* 0x41fd64 : entry - formats caller-supplied data into a stack buffer */
/*            and forwards it (with the node id) toward the dispatcher.*/
/* ------------------------------------------------------------------ */
int sub_41FD64(char *format, int a2, int a3)
{
  char s[260]; /* [sp+18h] [-104h] BYREF */

  memset(s, 0, 0x100u);
  sprintf(s, format, a3);
  /* semantic gap: mips_o32_asm flags a possible stale $a2 at this call,
   * but the callee body (sub_41FC08) uses only 2 formal arguments and the
   * evidence does not prove a value/position for a 3rd argument.  The
   * unresolved extra register is left as a gap, not invented. */
  return sub_41FC08(s, a2);
}

/* ------------------------------------------------------------------ */
/* 0x41fc08 : intermediate set dispatcher.  Renders the integer value  */
/*            into a string and drives both the debug trace call and   */
/*            the persistent xmldb "Set" operation.                    */
/* ------------------------------------------------------------------ */
int sub_41FC08(const char *a1, int a2)
{
  char s[256]; /* [sp+18h] [-100h] BYREF */

  memset(s, 0, sizeof(s));
  sprintf(s, "%d", a2);
  sub_41E574(1, "Set", a1, s);
  return xmldbc_set(0, 0, a1, s);
}

/* ------------------------------------------------------------------ */
/* 0x41e574 : debug-gate.  Reads "/runtime/snmp/debug" through the     */
/*            xmldb client and only emits the printf trace when the    */
/*            request mask (a1) intersects the debug flag.             */
/* ------------------------------------------------------------------ */
int sub_41E574(int a1, const char *a2, const char *a3, const char *a4)
{
  int result;      /* $v0 */
  char s[256];     /* [sp+20h] [-100h] BYREF */

  memset(s, 0, sizeof(s));
  xmldbc_get_wb(0, 0, "/runtime/snmp/debug", (int)s, 0x100u);
  result = atol(s);
  if ( (a1 & result) != 0 )
    return printf("action:%s       node:%s     value:%s\n", a2, a3, a4);
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x41d33c : xmldb "get with buffer" client wrapper.  Opens the       */
/*            connection, sends the request header+body via the sink,  */
/*            then reads the reply into the caller buffer.             */
/* ------------------------------------------------------------------ */
int xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5)
{
  int v8;          /* $s1 */
  int v9;          /* $s0 */
  short v10;       /* $v0 */

  v8 = sub_41CA40(a1);
  v9 = -1;
  if ( v8 >= 0 )
  {
    v10 = strlen(a3);
    v9 = -1;
    if ( sub_41CB38(v8, 1, a2, a3, v10 + 1) >= 0 )
    {
      /* semantic gap: mips_o32_asm flags a possible stale $a3 register at
       * this call, but the callee body (sub_41D11C) uses only 3 formal
       * arguments and no value/position for a 4th argument is proven.
       * The unresolved extra register is left as a gap, not invented. */
      sub_41D11C(v8, a4, a5);
      v9 = 0;
    }
    close(v8);
  }
  return v9;
}

/* ------------------------------------------------------------------ */
/* 0x41cb38 : SINK.  Serialises a 12-byte header (u16 tag, int value,  */
/*            u16 length) and then the payload, both via send().       */
/* ------------------------------------------------------------------ */
int sub_41CB38(int fd, short a2, int a3, const void *a4, unsigned short a5)
{
  ssize_t v7;      /* $v0 */
  int v8;          /* $v1 */
  ssize_t v9;      /* $v0 */
  unsigned short buf[2]; /* [sp+18h] [-10h] BYREF */
  int v12;               /* [sp+1Ch] [-Ch] */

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

/* ------------------------------------------------------------------ */
/* 0x41d078 : xmldb "set" client.  Joins key/value into one line and   */
/*            hands it to the generic request sender.                  */
/* ------------------------------------------------------------------ */
int xmldbc_set(const char *a1, int a2, const char *a3, const char *a4)
{
  short v6;        /* $v0 */
  char s[512];     /* [sp+20h] [-200h] BYREF */

  snprintf(s, 0x1FFu, "%s %s", a3, a4);
  s[511] = 0;
  v6 = strlen(s);
  return sub_41CBDC(a1, 2, a2, s, v6 + 1);
}

/* ------------------------------------------------------------------ */
/* 0x41ca40 : xmldb transport connect.  AF_UNIX/SOCK_DGRAM socket to   */
/*            the (defaulted) xmldb path; returns fd or -1.            */
/* ------------------------------------------------------------------ */
int sub_41CA40(const char *a1)
{
  int v2;          /* $v0 */
  int v3;          /* $s0 */
  int v4;          /* $dc (bool) */
  int result;      /* $v0 */
  /* IDA models this as `struct sockaddr addr` occupying 0x74 (116) bytes
   * while only sa_family/sa_data are touched.  Keep the exact 116-byte
   * shape (2 + 114) so the snprintf write and connect() length are
   * preserved without overflowing the object. */
  struct {
    unsigned short sa_family;
    char sa_data[114];
  } addr;          /* [sp+18h] [-74h] BYREF */

  v2 = socket(1, 2, 0);
  v3 = v2;
  if ( v2 < 0 )
    return -1;
  fcntl(v2, 2, 1);
  if ( !a1 )
    a1 = "/var/run/xmldb_sock";
  addr.sa_family = 1;
  snprintf(addr.sa_data, 0x6Cu, "%s", a1);
  v4 = sink_hook_connect(v3, (struct sockaddr *)&addr, 0x6Eu) >= 0;
  result = v3;
  if ( !v4 )
  {
    close(v3);
    return -1;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x41d11c : blocking reply reader.  Builds an fd_set for `fd`, then  */
/*            select()/read() loops until a short/NUL-terminated or    */
/*            fully-saturated read is observed; returns bytes read.    */
/* ------------------------------------------------------------------ */
unsigned int sub_41D11C(unsigned int fd, int a2, unsigned int a3)
{
  int v6;                /* $s4 */
  unsigned int v7;       /* $s5 */
  __fd_mask *v8;         /* $s1 */
  int v9;                /* $s3 */
  fd_set *p_readfds;     /* $v0 */
  int v11;               /* $dc (bool) */
  ssize_t v12;           /* $v0 */
  fd_set readfds;        /* [sp+20h] [-88h] BYREF */
  int v15;               /* [sp+A0h] [-8h] BYREF */
  unsigned int v16;      /* [sp+A4h] [-4h] */

  v6 = 1 << fd;
  v7 = 0;
  v15 = (int)&v15;
  v16 = 4 * (fd >> 5);
  v8 = &readfds.__fds_bits[v16 / 4];
  v9 = fd + 1;
  p_readfds = &readfds;
  while ( 1 )
  {
    do
    {
      p_readfds->__fds_bits[0] = 0;
      p_readfds = (fd_set *)((char *)p_readfds + 4);
    }
    while ( p_readfds != (fd_set *)&v15 );
    *v8 |= v6;
    v11 = select(v9, &readfds, 0, 0, 0) < 0;
    p_readfds = &readfds;
    if ( !v11 )
    {
      p_readfds = &readfds;
      if ( (v6 & *v8) != 0 )
      {
        v12 = read(fd, (void *)(a2 + v7), a3 - v7);
        if ( v12 <= 0 )
          break;
        v7 += v12;
        if ( !*(unsigned char *)(a2 + v7 - 1) )
          break;
        p_readfds = &readfds;
        if ( a3 >= v7 )
          break;
      }
    }
  }
  return v7;
}

/* ------------------------------------------------------------------ */
/* 0x41cbdc : generic request/response sender.  Connect, send via sink,*/
/*            then read the 12-byte reply whose trailing word carries   */
/*            the status returned to the caller.                       */
/* ------------------------------------------------------------------ */
int sub_41CBDC(const char *a1, short a2, int a3, const void *a4, unsigned short a5)
{
  int v8;          /* $s1 */
  int v9;          /* $s0 */
  unsigned char buf[8];  /* [sp+20h] [-10h] BYREF */
  int v12;               /* [sp+28h] [-8h] */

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
