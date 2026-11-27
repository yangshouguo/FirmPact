/*
 * Reconstruction for contract_bf48cee76e74
 * entry: sub_4103D4 (0x4103d4)  sink: system (0x43c124)
 *
 * Source-to-sink path:
 *   sub_4103D4 -> sub_40FCC4 -> lxmldbc_system -> system
 *
 * The tainted input (a2 of sub_40FCC4 / a1,a2 of sub_4103D4) is interpolated
 * into the shell command format string
 *   "/etc/scripts/wps.sh %s > /dev/console"
 * and executed by lxmldbc_system() through the libc system() sink.
 *
 * lxmldbc_system() at 0x43c124 is an external library function: the IDA export
 * is `export-type: disassembly-fallback` whose entire body is `.extern system`.
 * There is no firmware body to reconstruct, so the real libc system() (declared
 * by <stdlib.h>) is used as the sink endpoint.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_bf48cee76e74/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int _DWORD;
typedef unsigned char _BYTE;
typedef unsigned short _WORD;

/* ------------------------------------------------------------------ */
/* Base64 alphabet table used by sub_41B030 (aAbcdefghijklmn)          */
/* ------------------------------------------------------------------ */
static const char aAbcdefghijklmn_1[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* ------------------------------------------------------------------ */
/* Forward declarations                                                */
/* ------------------------------------------------------------------ */
int sub_4103D4(const char *a1, const char *a2);
int sub_40FCC4(int a1, const char *a2);
int lxmldbc_system(char *format, ...);
void usock_close(_DWORD *ptr);
ssize_t usock_send(int a1, const void *a2, size_t a3, int a4);
int sub_40F8A0(int a1, const char *a2, const char *a3, const char *a4, const char *a5);
_BYTE *base64encode(unsigned char *a1, int a2, int *a3);
ssize_t usock_recv_timed(int *a1, void *a2, size_t a3, int a4, __time_t a5);
int *usock_open(int a1, const char *a2);
int sub_41B030(unsigned char *a1, _BYTE *a2, int a3);
ssize_t sub_419A7C(int *a1, void *a2, size_t a3, int a4);

/* ------------------------------------------------------------------ */
/* Entry function (0x4103d4)                                           */
/*                                                                     */
/* NOTE (unresolved arg-count risk): the callsite evidence flags       */
/* sub_40FCC4 with a possible 3rd argument, but the bounded o32 window */
/* (0x410420-0x41042c) loads only $a0=5 (delay slot) and $a1="upnp:gdi"*/
/* -- no third argument register is ever materialized, and the callee  */
/* body has no third formal. The extra argument is therefore left as   */
/* an explicit semantic gap rather than invented.                      */
/* ------------------------------------------------------------------ */
int sub_4103D4(const char *a1, const char *a2)
{
  int v4; // $v0
  void *v5; // $s0
  int v6; // $s4
  int v7; // $s1
  int result; // $v0
  void *ptr; // [sp+20h] BYREF
  char s[2052]; // [sp+24h] BYREF

  ptr = 0;
  memset(s, 0, 0x800u);
  v4 = sub_40FCC4(5, "upnp:gdi");
  v5 = (void *)v4;
  if ( v4
    && (s[0] = 11, usock_send(v4, s, 1, 0x4000) > 0)
    && (v6 = usock_recv_timed(v5, s, 2048, 0, 30), v6 > 0)
    && strcasecmp(s, "busy")
    && base64encode((unsigned char *)s, v6, (int *)&ptr) )
  {
    v7 = 0;
    sub_40F8A0(200, a1, a2, "NewDeviceInfo", (const char *)ptr);
  }
  else
  {
    v7 = -1;
    sub_40F8A0(402, 0, 0, 0, 0);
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
/* sub_40FCC4 (0x40fcc4)                                               */
/*                                                                     */
/* RECOVERED VARIADIC CALLSITE (recovery_status=complete):             */
/*   lxmldbc_system("/etc/scripts/wps.sh %s > /dev/console", a2);      */
/* At 0x40FCF8 the o32 window sets only $a0 (format); $a1 still holds  */
/* the incoming second parameter a2, which fills the single %s and     */
/* reaches the system() sink.                                          */
/* ------------------------------------------------------------------ */
int sub_40FCC4(int a1, const char *a2)
{
  int v3; // $s2
  void *v4; // $s0
  int result; // $v0
  size_t v6; // $v0
  int v7; // $s1
  int v8; // $s0

  if ( a2 )
  {
    lxmldbc_system("/etc/scripts/wps.sh %s > /dev/console", a2);
    v3 = 0;
    while ( 1 )
    {
      ++v3;
      v4 = (void *)usock_open(0, "/var/run/wps_mc_usock");
      if ( v4 )
        break;
      sleep(1u);
      result = 0;
      if ( v3 == 5 )
        return result;
    }
    v6 = strlen(a2);
    usock_send((int)v4, a2, v6 + 1, 0);
    usock_close((_DWORD *)v4);
  }
  v7 = 0;
  do
  {
    ++v7;
    v8 = (int)usock_open(0, "/var/run/wps_inbupnpdev_usocket");
    if ( v8 )
      break;
    sleep(1u);
  }
  while ( v7 != 10 );
  return v8;
}

/* ------------------------------------------------------------------ */
/* lxmldbc_system (0x4164d4) - thin vsnprintf + system() wrapper       */
/* ------------------------------------------------------------------ */
int lxmldbc_system(char *format, ...)
{
  char s[1028]; // [sp+1Ch] BYREF
  va_list arg; // [sp+42Ch] BYREF

  va_start(arg, format);
  vsnprintf(s, 0x400u, format, arg);
  return sink_hook_system(s);
}

/* ------------------------------------------------------------------ */
/* usock_close (0x419c20)                                              */
/* ------------------------------------------------------------------ */
void usock_close(_DWORD *ptr)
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
/* usock_send (0x419bac)                                               */
/* ------------------------------------------------------------------ */
ssize_t usock_send(int a1, const void *a2, size_t a3, int a4)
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
/* sub_40F8A0 (0x40f8a0) - SOAP response builder                       */
/* ------------------------------------------------------------------ */
int sub_40F8A0(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
  int v9; // $v0
  int v10; // $s3
  char *v11; // $a0
  int v12; // $v0
  int v13; // $v0
  char s[4100]; // [sp+28h] BYREF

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
/* base64encode (0x41b248)                                             */
/* ------------------------------------------------------------------ */
_BYTE *base64encode(unsigned char *a1, int a2, int *a3)
{
  _BYTE *v5; // $v0
  _BYTE *v6; // $s1
  unsigned char *v7; // $v0
  unsigned int v8; // $s2
  unsigned char *v10; // $s3
  _BYTE *v11; // $a1
  unsigned int v12; // $s2
  int v13; // $a2
  int v14; // $v0

  v5 = malloc(4 * a2 / 3 + 5);
  *a3 = (int)v5;
  v6 = v5;
  if ( !a1 || !a2 )
  {
    *a3 = 0;
    return 0;
  }
  v7 = a1;
  v8 = (unsigned int)&a1[a2];
  while ( 1 )
  {
    v10 = v7 + 3;
    v11 = v6;
    if ( v8 < (unsigned int)(v7 + 3) )
      break;
    v6 += 4;
    sub_41B030(v7, v11, 3);
    v7 = v10;
  }
  v12 = v8 - (_DWORD)v7;
  v13 = 1;
  if ( v12 == 1 )
    goto LABEL_10;
  v13 = 2;
  if ( v12 == 2 )
  {
    v11 = v6;
LABEL_10:
    v6 += 4;
    sub_41B030(v7, v11, v13);
  }
  v14 = *a3;
  *v6 = 0;
  return &v6[-v14];
}

/* ------------------------------------------------------------------ */
/* sub_41B030 (0x41b030) - base64 triple encoder                       */
/* ------------------------------------------------------------------ */
int sub_41B030(unsigned char *a1, _BYTE *a2, int a3)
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

/* ------------------------------------------------------------------ */
/* usock_recv_timed (0x419ae0)                                         */
/* ------------------------------------------------------------------ */
ssize_t usock_recv_timed(int *a1, void *a2, size_t a3, int a4, __time_t a5)
{
  fd_set *p_readfds; // $v0
  int v10; // $a0
  ssize_t result; // $v0
  struct timeval timeout; // [sp+20h] BYREF
  fd_set readfds; // [sp+28h] BYREF
  char v14; // [sp+A8h] BYREF

  p_readfds = &readfds;
  timeout.tv_usec = 0;
  timeout.tv_sec = a5;
  do
  {
    p_readfds->__fds_bits[0] = 0;
    p_readfds = (fd_set *)((char *)p_readfds + 4);
  }
  while ( p_readfds != (fd_set *)&v14 );
  v10 = *a1 + 1;
  *((_DWORD *)&timeout + ((unsigned int)*a1 >> 5) + 2) |= 1 << *a1;
  result = select(v10, &readfds, 0, 0, &timeout);
  if ( result > 0 )
    return sub_419A7C(a1, a2, a3, a4);
  return result;
}

/* ------------------------------------------------------------------ */
/* usock_open (0x419c90)                                               */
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
/* sub_419A7C (0x419a7c) - recv/recvfrom dispatch                      */
/* ------------------------------------------------------------------ */
ssize_t sub_419A7C(int *a1, void *a2, size_t a3, int a4)
{
  int v4; // $v1
  int v6; // $a0
  struct sockaddr *addr; // $v0
  socklen_t addr_len[3]; // [sp+20h] BYREF

  v4 = a1[1];
  v6 = *a1;
  addr = (struct sockaddr *)((char *)a1 + 118);
  if ( !v4 )
    return recv(v6, a2, a3, a4);
  addr_len[0] = 110;
  return recvfrom(v6, a2, a3, a4, addr, addr_len);
}
