/*
 * Reconstructed source-to-sink path for contract_9a427fe45ca1
 * entry : sub_4205BC (0x4205bc)
 * sink  : sub_41CB38 (0x41cb38)
 *
 * Chain:
 *   sub_4205BC -> sub_41FDF8 -> { sub_41E574, xmldbc_set }
 *   sub_41FDF8 -> sub_41E574 -> xmldbc_get_wb -> { sub_41CA40, sub_41CB38, sub_41D11C }
 *   xmldbc_set -> sub_41CBDC -> { sub_41CA40, sub_41CB38 }
 *
 * The reconstruction preserves the decompiled control flow, data flow,
 * buffer lifetimes, cleanup paths (close) and sink-argument construction.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>

/* ---------------------------------------------------------------- prototypes */

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_9a427fe45ca1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4205BC(char *format, const char *a2, int a3, int a4);
int sub_41FDF8(const char *a1, const char *a2);
int sub_41E574(int a1, const char *a2, const char *a3, const char *a4);
int xmldbc_get_wb(const char *a1, int a2, const char *a3, char *a4, unsigned int a5);
int sub_41CB38(int fd, int16_t a2, int a3, const void *a4, uint16_t a5);
int xmldbc_set(const char *a1, int a2, const char *a3, const char *a4);
int sub_41CA40(const char *a1);
unsigned int sub_41D11C(unsigned int fd, char *a2, unsigned int a3);
int sub_41CBDC(const char *a1, int16_t a2, int a3, const void *a4, uint16_t a5);

/* ------------------------------------------------------------------ helpers */

/*
 * The original code typed this local as "struct sockaddr" but uses it as a
 * full 0x6E (110) byte AF_UNIX address: sa_family followed by a 0x6C byte
 * path buffer.  Model the exact on-stack shape so the snprintf/connect sizes
 * are reproduced without truncation.
 */
struct xmldb_sockaddr
{
  uint16_t sa_family;
  char     sa_data[108];
};

/* ----------------------------------------------------------------- entries */

int sub_4205BC(char *format, const char *a2, int a3, int a4)
{
  char s[256];

  memset(s, 0, sizeof(s));
  sprintf(s, format, a3, a4);
  return sub_41FDF8(s, a2);
}

int sub_41FDF8(const char *a1, const char *a2)
{
  sub_41E574(1, "Set", a1, a2);
  return xmldbc_set(0, 0, a1, a2);
}

int sub_41E574(int a1, const char *a2, const char *a3, const char *a4)
{
  int result;
  char s[256];

  memset(s, 0, sizeof(s));
  xmldbc_get_wb(0, 0, "/runtime/snmp/debug", s, 0x100u);
  result = atol(s);
  if ( (a1 & result) != 0 )
    return printf("action:%s       node:%s     value:%s\n", a2, a3, a4);
  return result;
}

int xmldbc_get_wb(const char *a1, int a2, const char *a3, char *a4, unsigned int a5)
{
  int v8;
  int v9;
  int v10;

  v8 = sub_41CA40(a1);
  v9 = -1;
  if ( v8 >= 0 )
  {
    v10 = strlen(a3);
    v9 = -1;
    if ( sub_41CB38(v8, 1, a2, a3, (uint16_t)(v10 + 1)) >= 0 )
    {
      sub_41D11C(v8, a4, a5);
      v9 = 0;
    }
    close(v8);
  }
  return v9;
}

/* sink endpoint: builds the 12 byte request header then sends the payload */
int sub_41CB38(int fd, int16_t a2, int a3, const void *a4, uint16_t a5)
{
  ssize_t v7;
  int v8;
  ssize_t v9;
  struct
  {
    uint16_t cmd;    /* a2 : command type            (offset 0) */
    uint16_t len;    /* a5 : payload length          (offset 2) */
    int32_t  val;    /* a3 : word written by caller  (offset 4) */
    int32_t  unused; /*     untouched stack word     (offset 8) */
  } buf;

  buf.cmd = a2;
  buf.val = a3;
  buf.len = a5;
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

int xmldbc_set(const char *a1, int a2, const char *a3, const char *a4)
{
  int16_t v6;
  char s[512];

  snprintf(s, 0x1FFu, "%s %s", a3, a4);
  s[511] = 0;
  v6 = strlen(s);
  return sub_41CBDC(a1, 2, a2, s, (uint16_t)(v6 + 1));
}

int sub_41CA40(const char *a1)
{
  int v2;
  int v3;
  int result;
  struct xmldb_sockaddr addr;

  v2 = socket(1, 2, 0);
  v3 = v2;
  if ( v2 < 0 )
    return -1;
  fcntl(v2, 2, 1);
  if ( !a1 )
    a1 = "/var/run/xmldb_sock";
  addr.sa_family = 1;
  snprintf(addr.sa_data, 0x6Cu, "%s", a1);
  result = v3;
  if ( sink_hook_connect(v3, (struct sockaddr *)&addr, 0x6Eu) < 0 )
  {
    close(v3);
    return -1;
  }
  return result;
}

unsigned int sub_41D11C(unsigned int fd, char *a2, unsigned int a3)
{
  int v6;
  unsigned int v7;
  __fd_mask *v8;
  int v9;
  fd_set readfds;
  unsigned int v16;
  ssize_t v12;
  int v11;
  char *p_readfds;

  v6 = 1 << fd;
  v7 = 0;
  v16 = 4 * (fd >> 5);
  v8 = &readfds.__fds_bits[v16 / 4];
  v9 = fd + 1;
  while ( 1 )
  {
    p_readfds = (char *)&readfds;
    do
    {
      *(int *)p_readfds = 0;
      p_readfds += 4;
    }
    while ( p_readfds != (char *)&readfds + sizeof(readfds) );
    *v8 |= v6;
    v11 = select(v9, &readfds, 0, 0, 0) < 0;
    if ( !v11 )
    {
      if ( (v6 & *v8) != 0 )
      {
        v12 = read(fd, a2 + v7, a3 - v7);
        if ( v12 <= 0 )
          break;
        v7 += v12;
        if ( !a2[v7 - 1] )
          break;
        if ( a3 >= v7 )
          break;
      }
    }
  }
  return v7;
}

int sub_41CBDC(const char *a1, int16_t a2, int a3, const void *a4, uint16_t a5)
{
  int v8;
  int v9;
  struct
  {
    uint8_t data[8]; /* first 8 bytes of the 12 byte reply  */
    int32_t ret;     /* reply word read into old v12 slot   */
  } buf;

  v8 = sub_41CA40(a1);
  v9 = -1;
  if ( v8 >= 0 )
  {
    v9 = -1;
    if ( sub_41CB38(v8, a2, a3, a4, a5) >= 0 )
    {
      read(v8, &buf, 0xCu);
      v9 = buf.ret;
    }
    close(v8);
  }
  return v9;
}
