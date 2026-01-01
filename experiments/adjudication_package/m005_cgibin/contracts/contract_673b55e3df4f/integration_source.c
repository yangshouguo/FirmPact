/*
 * Reconstruction of contract_673b55e3df4f (m005_cgibin)
 *
 * Source-to-sink path:
 *   sub_40FDC4 (0x40fdc4)
 *     -> sub_40F6B4 (0x40f6b4)          [device/IPC setup, spawns wps.sh]
 *     -> lxmldbc_system (0x415e34)      [vsnprintf into stack buffer]
 *     -> system (0x43ae98)              [SINK]
 *
 * Secondary (response construction, also reachable from the entry):
 *   sub_40FDC4 -> sub_40F290 (0x40f290) -> printf/puts   (SOAP body)
 *
 * Every body below is reconstructed from the IDA decompilation of the
 * original image; global storage shape, call order, argument construction,
 * loop/cleanup structure and the base64 output buffer lifetime are kept.
 *
 * `system` (0x43ae98) has no decompilable body in the original image: the
 * disassembly export is the fallback record
 *   "43AE98: .extern system  (fallback-reason: decompile returned None)"
 * i.e. it is the external libc entry point, so it is declared through
 * <stdlib.h> instead of being re-implemented (a hand written body would be
 * invented semantics for the endpoint).
 *
 * Note on pointer-typed integer parameters in the original decompile: the
 * target is mips_o32, where int and pointers are the same width. The
 * base64encode out-parameter is rendered here as `void **` so the pointer
 * value handed back to the caller is not truncated when the file is built
 * for a 64-bit host; the stored value (allocation base) is unchanged.
 */

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

/* ------------------------------------------------------------------ */
/* global storage                                                      */
/* ------------------------------------------------------------------ */

/* original symbol: aAbcdefghijklmn_1 -- base64 alphabet (read-only) */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_673b55e3df4f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
const char aAbcdefghijklmn_1[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* ------------------------------------------------------------------ */
/* prototypes                                                          */
/* ------------------------------------------------------------------ */

int sub_40FDC4(const char *a1, const char *a2);
int *sub_40F6B4(int a1, const char *a2);
int lxmldbc_system(char *format, ...);
int sub_40F290(int a1, const char *a2, const char *a3, const char *a4, const char *a5);
ssize_t usock_send(int *a1, const void *a2, size_t a3, int a4);
ssize_t usock_recv_timed(int *a1, void *a2, size_t a3, int a4, time_t a5);
void usock_close(int *ptr);
int *usock_open(int a1, const char *a2);
ssize_t sub_4193DC(int *a1, void *a2, size_t a3, int a4);
unsigned char *base64encode(unsigned char *a1, int a2, void **a3);
int sub_41A990(unsigned char *a1, char *a2, int a3);

/* ------------------------------------------------------------------ */
/* entry function (0x40fdc4)                                           */
/* ------------------------------------------------------------------ */

int sub_40FDC4(const char *a1, const char *a2)
{
  int *v4; // $v0
  int *v5; // $s0
  ssize_t v6; // $s4
  int v7; // $s1
  int result; // $v0
  void *ptr; // [sp+20h] [-808h] BYREF
  char s[2052]; // [sp+24h] [-804h] BYREF

  ptr = 0;
  memset(s, 0, 0x800u);
  v4 = sub_40F6B4(5, "upnp:gdi");
  v5 = v4;
  if ( v4
    && (s[0] = 11, usock_send(v4, s, 1u, 0x4000) > 0)
    && (v6 = usock_recv_timed(v5, s, 0x800u, 0, 30), v6 > 0)
    && strcasecmp(s, "busy")
    && base64encode((unsigned char *)s, v6, &ptr) )
  {
    v7 = 0;
    sub_40F290(200, a1, a2, "NewDeviceInfo", (const char *)ptr);
  }
  else
  {
    v7 = -1;
    sub_40F290(402, 0, 0, 0, 0);
  }
  if ( ptr )
    free(ptr);
  result = v7;
  if ( v5 )
  {
    usock_close(v5);
    return v7;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* sub_40F6B4 (0x40f6b4)                                               */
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
      v4 = usock_open(0, "/var/run/wps_mc_usock");
      if ( v4 )
        break;
      sleep(1u);
      result = 0;
      if ( v3 == 5 )
        return result;
    }
    v6 = strlen(a2);
    usock_send(v4, a2, v6 + 1, 0);
    usock_close(v4);
  }
  v7 = 0;
  do
  {
    ++v7;
    v8 = usock_open(0, "/var/run/wps_inbupnpdev_usocket");
    if ( v8 )
      break;
    sleep(1u);
  }
  while ( v7 != 10 );
  return v8;
}

/* ------------------------------------------------------------------ */
/* lxmldbc_system (0x415e34)                                           */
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
/* sub_40F290 (0x40f290)                                               */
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
           "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\n"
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
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/ s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\n"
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
/* usock_send (0x41950c)                                               */
/* ------------------------------------------------------------------ */

ssize_t usock_send(int *a1, const void *a2, size_t a3, int a4)
{
  ssize_t result; // $v0

  if ( !a1[1] )
    return send(a1[0], a2, a3, a4);
  result = -1;
  if ( *((char *)a1 + 120) )
    return sendto(a1[0], a2, a3, a4, (const struct sockaddr *)((char *)a1 + 118), 0x6Eu);
  return result;
}

/* ------------------------------------------------------------------ */
/* usock_recv_timed (0x419440)                                         */
/* ------------------------------------------------------------------ */

ssize_t usock_recv_timed(int *a1, void *a2, size_t a3, int a4, time_t a5)
{
  int v10; // $a0
  ssize_t result; // $v0
  struct timeval timeout; // [sp+20h] [-8Ch] BYREF
  fd_set readfds; // [sp+28h] [-84h] BYREF

  timeout.tv_usec = 0;
  timeout.tv_sec = a5;
  /* clear the whole fd_set (original: 4-byte stores up to &readfds+0x80) */
  FD_ZERO(&readfds);
  v10 = *a1 + 1;
  /* set the bit for *a1 in readfds */
  FD_SET(*a1, &readfds);
  result = select(v10, &readfds, 0, 0, &timeout);
  if ( result > 0 )
    return sub_4193DC(a1, a2, a3, a4);
  return result;
}

/* ------------------------------------------------------------------ */
/* usock_close (0x419580)                                              */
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
/* usock_open (0x4195f0)                                               */
/* ------------------------------------------------------------------ */

int *usock_open(int a1, const char *a2)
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
        *((unsigned short *)v5 + 4) = 1;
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
          *((unsigned short *)v5 + 59) = 1;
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
/* sub_4193DC (0x4193dc)                                               */
/* ------------------------------------------------------------------ */

ssize_t sub_4193DC(int *a1, void *a2, size_t a3, int a4)
{
  int v4; // $v1
  int v6; // $a0
  struct sockaddr *addr; // $v0
  socklen_t addr_len[3]; // [sp+20h] [-Ch] BYREF

  v4 = a1[1];
  v6 = a1[0];
  addr = (struct sockaddr *)((char *)a1 + 118);
  if ( !v4 )
    return recv(v6, a2, a3, a4);
  addr_len[0] = 110;
  return recvfrom(v6, a2, a3, a4, addr, addr_len);
}

/* ------------------------------------------------------------------ */
/* base64encode (0x41aba8)                                             */
/* ------------------------------------------------------------------ */

unsigned char *base64encode(unsigned char *a1, int a2, void **a3)
{
  unsigned char *v5; // $v0
  unsigned char *v6; // $s1
  unsigned char *v7; // $v0
  unsigned char *v8; // $s2
  unsigned char *v10; // $s3
  unsigned char *v11; // $a1
  int v12; // $s2
  int v13; // $a2
  unsigned char *v14; // $v0

  v5 = malloc(4 * a2 / 3 + 5);
  *a3 = v5;
  v6 = v5;
  if ( !a1 || !a2 )
  {
    *a3 = 0;
    return 0;
  }
  v7 = a1;
  v8 = &a1[a2];
  while ( 1 )
  {
    v10 = v7 + 3;
    v11 = v6;
    if ( v8 < v7 + 3 )
      break;
    v6 += 4;
    sub_41A990(v7, (char *)v11, 3);
    v7 = v10;
  }
  v12 = v8 - v7;
  v13 = 1;
  if ( v12 == 1 )
    goto LABEL_10;
  v13 = 2;
  if ( v12 == 2 )
  {
    v11 = v6;
LABEL_10:
    v6 += 4;
    sub_41A990(v7, (char *)v11, v13);
  }
  v14 = *a3;
  *v6 = 0;
  return (unsigned char *)(v6 - v14);
}

/* ------------------------------------------------------------------ */
/* sub_41A990 (0x41a990)                                               */
/* ------------------------------------------------------------------ */

int sub_41A990(unsigned char *a1, char *a2, int a3)
{
  char v3; // $v1
  int result; // $v0

  v3 = 61;
  *a2 = aAbcdefghijklmn_1[*a1 >> 2];
  a2[1] = aAbcdefghijklmn_1[(a1[1] >> 4) | (16 * (*a1 & 3))];
  if ( a3 >= 2 )
    v3 = aAbcdefghijklmn_1[(4 * (a1[1] & 0xF)) | (a1[2] >> 6)];
  a2[2] = v3;
  result = 61;
  if ( a3 >= 3 )
    result = (unsigned char)aAbcdefghijklmn_1[a1[2] & 0x3F];
  a2[3] = result;
  return result;
}
