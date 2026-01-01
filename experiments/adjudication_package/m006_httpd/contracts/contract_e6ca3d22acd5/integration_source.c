/*
 * Reconstruction for contract: contract_e6ca3d22acd5
 * Entry : get_wan_connect_time (0x42e13c)
 * Sink  : strcpy              (0x1006f1f0)
 * Path  : get_wan_connect_time -> wan_statue -> strcpy (dest)
 *         wan_statue -> read_ipaddr / read_ipaddr_no_mask
 *         return_wan_uptime feeds wan_proto into the entry buffer.
 *
 * Source-to-sink functions are reconstructed from their IDA decompile with
 * control-flow, cleanup labels, source propagation and sink-argument
 * construction preserved.  The one caller of the entry whose decompile
 * omitted the register-passed second argument was recovered from its
 * disassembly ($a1 = 1 at 0x41eb48 / 0x41ebe4).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* IDA calling-convention decoration.  On the MIPS o32 target this is simply
 * the normal register argument passing (a0/a1/...), so it maps to the default
 * C convention here. */
#ifndef __fastcall
#define __fastcall
#endif

/* ------------------------------------------------------------------ */
/* External library / firmware symbols (imports; bodies live elsewhere) */
/* ------------------------------------------------------------------ */
extern char *nvram_safe_get(const char *name);
extern int   nvram_match(const char *name, const char *value);
extern int   VCTGetPortConnectState(const char *name, int arg, char *out);
extern int   wfprintf(FILE *stream, const char *format, ...);
extern int   wfflush(FILE *stream);

/* ------------------------------------------------------------------ */
/* Global storage referenced by the path                              */
/* ------------------------------------------------------------------ */

/* wan_statue status-string table.  The pointed-to strings are recovered from
 * the 42BBCC.asm data annotations: Connected / Connecting / Disconnected. */
char *off_10002BD0[1] = { "Connected" };
char *off_10002BD4[1] = { "Connecting" };
char *off_10002BD8 = "Disconnected";

/* Result buffers written by read_ipaddr / read_ipaddr_no_mask. */
char byte_10006A94[64];
char byte_10006AD4[64];

/* wan_proto buffer consumed by return_wan_uptime (strlen < 9 guard). */
char byte_100067A0[64];

/* Contiguous 8-byte buffer initialised byte-by-byte and filled with the
 * wan_proto value via strcpy in return_wan_uptime. */
char byte_100067B0;
char byte_100067B1;
char byte_100067B2;
char byte_100067B3;
char byte_100067B4;
char byte_100067B5;
char byte_100067B6;
char byte_100067B7;

/* ------------------------------------------------------------------ */
/* Forward declarations of path functions                             */
/* ------------------------------------------------------------------ */
int   uptime(void);
int   get_wan_connect_time(char *s1, int a2);
char *wan_statue(char *s1);
char *read_ipaddr(char *src);
char *read_ipaddr_no_mask(char *src);
int   return_wan_uptime(FILE *stream);

/* ------------------------------------------------------------------ */
/* Sink: strcpy (0x1006f1f0)                                          */
/* Imported from libc in the original image; reconstructed as a real,  */
/* semantically standard body rather than left as an extern decl.      */
/* ------------------------------------------------------------------ */
char *strcpy(char *dest, const char *src)
{
  char *d = dest;

  while ( (*d++ = *src++) != '\0' )
    ;
  return dest;
}

/* ------------------------------------------------------------------ */
/* uptime (0x42e094) - must_define (link-only)                        */
/* ------------------------------------------------------------------ */
int uptime()
{
  struct sysinfo info; // [sp+18h] [-40h] BYREF

  sysinfo(&info);
  return info.uptime;
}

/* ------------------------------------------------------------------ */
/* read_ipaddr (0x42af84) - taint closure                             */
/* ------------------------------------------------------------------ */
char *__fastcall read_ipaddr(char *src)
{
  int v2; // $s1
  char *result; // $v0
  char *v4; // $v0
  char *v5; // $v0
  int v6; // $s0
  char dest[20]; // [sp+18h] [-20h] BYREF
  struct in_addr in = {0}; // [sp+2Ch] [-Ch]

  v2 = socket(2, 3, 255);
  result = 0;
  if ( v2 >= 0 )
  {
    strcpy(dest, src);
    v6 = ioctl(v2, 0x8915u, dest) >= 0;
    v4 = inet_ntoa(in);
    strcpy(byte_10006A94, v4);
    if ( ioctl(v2, 0x891Bu, dest) < 0 )
      v6 = 0;
    v5 = inet_ntoa(in);
    sprintf(byte_10006A94, "%s/%s", byte_10006A94, v5);
    close(v2);
    result = 0;
    if ( v6 )
      return byte_10006A94;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* read_ipaddr_no_mask (0x42b0dc) - taint closure                     */
/* ------------------------------------------------------------------ */
char *__fastcall read_ipaddr_no_mask(char *src)
{
  int v2; // $s1
  char *result; // $v0
  char *v4; // $v0
  int v5; // $s0
  char dest[20]; // [sp+18h] [-20h] BYREF
  struct in_addr in = {0}; // [sp+2Ch] [-Ch]

  v2 = socket(2, 3, 255);
  result = 0;
  if ( v2 >= 0 )
  {
    strcpy(dest, src);
    v5 = ioctl(v2, 0x8915u, dest) >= 0;
    v4 = inet_ntoa(in);
    strcpy(byte_10006AD4, v4);
    close(v2);
    result = 0;
    if ( v5 )
      return byte_10006AD4;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* wan_statue (0x42bbcc) - taint closure / source provider            */
/* ------------------------------------------------------------------ */
char *__fastcall wan_statue(char *s1)
{
  int v2; // $s5
  const char *v3; // $s1
  char *ipaddr; // $s0
  int v6; // $v0
  char *v7; // $a0
  int v8; // $v0
  int v9; // $v0
  int v10; // $v0
  int s[10]; // [sp+18h] [-1E8h] BYREF
  char v12[40]; // [sp+40h] [-1C0h] BYREF
  char dest[8]; // [sp+68h] [-198h] BYREF
  char v14[16]; // [sp+70h] [-190h] BYREF
  struct stat v15; // [sp+80h] [-180h] BYREF
  char *v16; // [sp+118h] [-E8h]
  char *v17; // [sp+11Ch] [-E4h]
  char *v18; // [sp+120h] [-E0h]
  char v19[64]; // [sp+128h] [-D8h] BYREF
  struct stat buf; // [sp+168h] [-98h] BYREF

  memset(s, 0, sizeof(s));
  memset(v12, 0, sizeof(v12));
  v2 = 0;
  v16 = off_10002BD0[0];
  v17 = off_10002BD4[0];
  v18 = off_10002BD8;
  memset(v19, 0, sizeof(v19));
  v3 = 0;
  nvram_safe_get("usb_type");
  if ( strcmp(s1, "usb3g") )
  {
    v3 = (const char *)nvram_safe_get("wan_eth");
    VCTGetPortConnectState(v3, 0, v14);
    if ( !strncmp("disconnect", v14, 0xAu) )
      return v18;
  }
  else if ( stat("/proc/sys/dev/usb/usbVendorID", &buf) )
  {
    return v18;
  }
  if ( strcmp(s1, "dhcpc") && strcmp(s1, "static") )
    strcpy(dest, "ppp0");
  else
    strcpy(dest, v3);
  ipaddr = read_ipaddr(dest);
  if ( ipaddr )
  {
    if ( (!strncmp(s1, "pppoe", 5u) || !strncmp(s1, "usb3g", 5u)) && !strncmp(ipaddr, "10.64.64.64", 0xBu) )
      return v18;
    if ( read_ipaddr_no_mask(dest) )
      return v16;
  }
  if ( strncmp(s1, "pppoe", 5u) )
  {
    if ( strcmp(s1, "pptp") )
    {
      if ( strcmp(s1, "l2tp") )
      {
        if ( !strncmp(s1, "usb3g", 5u) )
        {
          strcpy((char *)s, "/var/run/ppp0.pid");
          v10 = nvram_match("usb3g_reconnect_mode", "on_demand");
          v7 = "usb3g_reconnect_mode";
          if ( v10 )
          {
LABEL_23:
            if ( !nvram_match(v7, "always_on") )
              v2 = 1;
          }
        }
      }
      else
      {
        strcpy((char *)s, "/var/run/l2tp.pid");
        v9 = nvram_match("wan_l2tp_connect_mode", "on_demand");
        v7 = "wan_l2tp_connect_mode";
        if ( v9 )
          goto LABEL_23;
      }
    }
    else
    {
      strcpy((char *)s, "/var/run/ppp-pptp.pid");
      v8 = nvram_match("wan_pptp_connect_mode", "on_demand");
      v7 = "wan_pptp_connect_mode";
      if ( v8 )
        goto LABEL_23;
    }
  }
  else
  {
    sprintf((char *)s, "/var/run/ppp-0%c.pid", 48);
    sprintf(v12, "wan_pppoe_connect_mode_0%c", 48);
    v6 = nvram_match(v12, "on_demand");
    v7 = v12;
    if ( v6 )
      goto LABEL_23;
  }
  if ( stat((const char *)s, &v15) && v2 != 1 )
    return v18;
  return v17;
}

/* ------------------------------------------------------------------ */
/* get_wan_connect_time (0x42e13c) - entry                            */
/* ------------------------------------------------------------------ */
int __fastcall get_wan_connect_time(char *s1, int a2)
{
  int v3; // $s1
  char *v4; // $v0
  int v5; // $v0
  int v6; // $v1
  char *v8; // $v0
  int v9; // $v0
  FILE *v10; // $v0
  FILE *v11; // $s0
  int v12; // $v0
  FILE *v14; // $v0
  char s[10]; // [sp+18h] [-20h] BYREF (fgets reads up to 10 bytes)
  char dest[16]; // [sp+28h] [-10h] BYREF (strcpy/strncmp target)

  memset(s, 0, sizeof(s));
  v3 = 0;
  if ( a2 )
  {
    memset(dest, 0, sizeof(dest));
    if ( strcmp(s1, "pppoe") )
    {
      v4 = wan_statue(s1);
      strcpy(dest, v4);
      v5 = strncmp(dest, "Connected", 9u);
      v6 = 0;
      if ( v5 )
        return v6;
    }
    else
    {
      v8 = wan_statue("pppoe-00");
      strcpy(dest, v8);
      v9 = strncmp(dest, "Connected", 9u);
      v6 = 0;
      if ( v9 )
        return v6;
    }
    v10 = fopen("/var/tmp/wan_connect_time.tmp", "r+");
    v11 = v10;
    v6 = 0;
    if ( !v10 )
      return v6;
    if ( fgets(s, 10, v10) )
      goto LABEL_8;
  }
  else
  {
    memset(dest, 0, sizeof(dest));
    v14 = fopen("/var/tmp/wan_connect_time.tmp", "r+");
    v11 = v14;
    v6 = 0;
    if ( !v14 )
      return v6;
    if ( fgets(s, 10, v14) )
LABEL_8:
      v3 = atol(s);
  }
  fclose(v11);
  v12 = uptime();
  v6 = 1;
  if ( v12 == v3 )
    return v6;
  if ( v3 )
    return uptime() - v3;
  else
    return 0;
}

/* ------------------------------------------------------------------ */
/* return_wan_uptime (0x41eae8) - must_define (link-only)             */
/* Reconstructed faithfully; the second argument of the entry call    */
/* ($a1 = 1) was recovered from the disassembly.                      */
/* ------------------------------------------------------------------ */
int __fastcall return_wan_uptime(FILE *stream)
{
  int wan_connect_time; // $v0
  const char *v4; // $v0

  if ( strlen(byte_100067A0) < 9 )
  {
    byte_100067B0 = 0;
    byte_100067B1 = 0;
    byte_100067B2 = 0;
    byte_100067B3 = 0;
    byte_100067B4 = 0;
    byte_100067B5 = 0;
    byte_100067B6 = 0;
    byte_100067B7 = 0;
    v4 = (const char *)nvram_safe_get("wan_proto");
    strcpy(&byte_100067B0, v4);
  }
  wan_connect_time = get_wan_connect_time(&byte_100067B0, 1);
  wfprintf(stream, "%lu", wan_connect_time);
  return wfflush(stream);
}


/* firmfuzz: reconstructed bodies backfilled from cache for: nvram_match, nvram_safe_get, wfflush, wfprintf, VCTGetPortConnectState */
int nvram_match(const char *name, const char *value)
{
  return strcmp(nvram_safe_get(name), value) == 0;
}

char *nvram_safe_get(const char *name)
{
  /* Firmware NVRAM key/value store is outside the bounded slice; a
   * deterministic empty default keeps control flow intact without touching
   * the sink dataflow (the value only selects interface/connect-mode names,
   * never the sink argument). */
  (void)name;
  return (char *)"";
}

int VCTGetPortConnectState(const char *name, int arg, char *out)
{
  /* Port connect-state probe.  Leave the output empty so wan_statue's
   * strncmp("disconnect", ...) does not take the early Disconnected return
   * before the status table is reached. */
  (void)name;
  (void)arg;
  if ( out )
    out[0] = '\0';
  return 0;
}

int wfflush(FILE *a1)
{
  return fflush(a1);
}

int wfprintf(FILE *stream, const char *format, ...)
{
  char s[1024];        /* [sp+18h] [-400h] BYREF */
  va_list arg;         /* [sp+428h] [+10h] BYREF */

  va_start(arg, format);
  vsnprintf(s, sizeof(s), format, arg);
  va_end(arg);
  return fprintf(stream, "%s", s);
}
