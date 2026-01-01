/*
 * Reconstruction of the source->sink path contract_f6038b83cdc7
 *   entry : wfanotify_main (0x410a6c)
 *   sink  : strcpy         (0x43aef4)
 *
 * All function bodies below are transcribed from the IDA decompile / disassembly
 * of dir-816l_revb (big-endian MIPS o32).  __fastcall / __noreturn annotations of
 * the IDA output are dropped (they are decompiler annotations, not C), but every
 * argument, branch, loop, fallthrough, cleanup path and the sink-argument
 * construction are preserved.
 *
 * Recovered decompiler gaps (from 410A6C.asm):
 *   - fopen(input,  aOther+4)          -> "r"          (mode literal resolved)
 *   - fopen(output, stream._unused2+16) -> "w"          (write mode for fprintf)
 *   - strcpy(dest, dword_439124) at 0x410c2c is the sink: `dest` is a 17 byte
 *     stack buffer receiving the attacker controlled -m MAC string.
 *   - s/dest/ptr are contiguous on the stack (sp+0x1a4 / +0x1a5 / +0x1b6); they
 *     are modelled as one struct so base64encode(&s, v7+18) reads the whole
 *     event record while snprintf(&s, 0x800) overlays the same storage.
 *
 * Semantic gaps left explicit (no argument invented):
 *   - sub_4102E0 / sub_410824 "argument count risks" (asm claims 3/4, the callee
 *     bodies use 1/2).  Calls are kept exactly as the reconstructed callee
 *     signatures require.
 */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/sysinfo.h>
#include <netdb.h>
#include <netinet/in.h>

typedef unsigned char  _BYTE;
typedef unsigned short _WORD;
typedef unsigned int   _DWORD;
typedef short          __int16;

/* ------------------------------------------------------------------ */
/* globals (firmware storage)                                          */
/* ------------------------------------------------------------------ */
char        *dword_439120;   /* -f input file                     */
char        *dword_439124;   /* -m MAC address string (sink src)  */
char        *dword_43912C;   /* -o output file                    */
char        *dword_439128;   /* -r root node                      */
signed char  byte_4371B0;    /* -t type                           */

/* base64 alphabet (aAbcdefghijklmn_1) */
static const char aAbcdefghijklmn_1[64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* contiguous stack event record: type(1) + mac(17) + payload(2034) */
struct wlan_ev
{
  char  s;          /* byte_4371B0 */
  char  dest[17];   /* MAC address  -> strcpy() sink target */
  _BYTE ptr[2034];  /* bytes read from the input file/stdin */
};

/* sockaddr storage wide enough for the unix path used by sub_41520C */
struct sockaddr_big
{
  unsigned short sa_family;
  char           sa_data[108];
};

/* ------------------------------------------------------------------ */
/* prototypes                                                          */
/* ------------------------------------------------------------------ */
void          sub_4102E0(int status) __attribute__((noreturn));
int           sub_41520C(const char *a1);
int           sub_4152EC(int fd, __int16 a2, int a3, const void *a4, unsigned short a5);
unsigned int  sub_4157F4(unsigned int fd, int a2, unsigned int a3);
int           sub_415384(const char *a1, unsigned short a2, int a3, const void *a4, unsigned short a5);
int           xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5);
int           xmldbc_del(const char *a1, int a2, const char *a3);
int           xmldbc_set(const char *a1, int a2, const char *a3, const char *a4);
void          sub_41031C(const char *a1, const char *a2, const char *a3);
int           sub_410824(const char *a1, const char *a2);
_BYTE        *base64encode(unsigned char *a1, int a2, int *a3);
int           sub_41A990(unsigned char *a1, _BYTE *a2, int a3);
int           sloop_uptime(void);
int           wfanotify_main(int a1, char *const *a2);

/* ------------------------------------------------------------------ */
/* 0x410a6c : wfanotify_main  (ENTRY)                                  */
/* ------------------------------------------------------------------ */
int wfanotify_main(int a1, char *const *a2)
{
  int v3;                 /* $a0 */
  int v4;                 /* $v0 */
  int v5;                 /* $v0 */
  FILE *v6;               /* $s0 */
  size_t v7;              /* $s1 */
  const char *v8;         /* $a3 */
  int v9;                 /* $s0 */
  int i;                  /* $s1 */
  int v11;                /* $v0 */
  int v12;                /* $a3 */
  FILE *v13;              /* $v0 */
  FILE *v14;              /* $s1 */
  void *v16;              /* [sp+20h] BYREF */
  char nptr[128];         /* [sp+24h] BYREF */
  char v18[256];          /* [sp+A4h] BYREF */
  struct wlan_ev ev;      /* [sp+1A4h] : s / dest / ptr */

  v16 = 0;
  while ( 2 )
  {
    v4 = getopt(a1, a2, "hr:m:t:f:o:");
    if ( v4 > 0 )
    {
      v3 = -1;
      switch ( v4 )
      {
        case 'f':
          dword_439120 = optarg;
          continue;
        case 'g':
        case 'i':
        case 'j':
        case 'k':
        case 'l':
        case 'n':
        case 'p':
        case 'q':
        case 's':
          v3 = -1;
          goto LABEL_10;
        case 'h':
          v3 = 0;
          goto LABEL_10;
        case 'm':
          dword_439124 = optarg;
          continue;
        case 'o':
          dword_43912C = optarg;
          continue;
        case 'r':
          dword_439128 = optarg;
          continue;
        case 't':
          byte_4371B0 = (signed char)atoi(optarg);
          continue;
        default:
LABEL_10:
          sub_4102E0(v3);
      }
    }
    break;
  }
  v5 = 0;
  if ( !dword_439124 )
  {
    puts("No MAC address string specified!");
    v5 = -1;
  }
  if ( byte_4371B0 < 0 )
  {
    puts("No type specified!");
    goto LABEL_17;
  }
  if ( v5 )
LABEL_17:
    sub_4102E0(-1);
  if ( dword_439120 )
    v6 = fopen(dword_439120, "r");
  else
    v6 = stdin;
  v7 = 0;
  ev.s = byte_4371B0;
  strcpy(ev.dest, dword_439124);            /* <-- SINK: 17-byte `dest` */
  if ( v6 )
  {
    v7 = fread(ev.ptr, 1u, 0x7EEu, v6);
    if ( dword_439120 )
      fclose(v6);
  }
  base64encode((unsigned char *)&ev.s, (int)(v7 + 18), (int *)&v16);
  v8 = (const char *)v16;
  if ( !v16 )
    v8 = "";
  snprintf(
    &ev.s,
    0x800u,
    "<?xml version=\"1.0\"?>\r\n"
    "<e:propertyset xmlns:e=\"urn:schemas-upnp-org:event-1-0\">\r\n"
    "\t<e:property>\r\n"
    "\t\t<WLANEvent>%s</WLANEvent>\r\n"
    "\t</e:property>\r\n"
    "\t<e:property><APStatus>0</APStatus></e:property>\r\n"
    "\t<e:property><STAStatus>0</STAStatus></e:property>\r\n"
    "</e:propertyset>\r\n",
    v8);
  if ( v16 )
    free(v16);
  if ( dword_439128 )
  {
    v9 = sub_410824(dword_439128, &ev.s);
  }
  else
  {
    snprintf(v18, 0x100u, "/runtime/services/upnp/inf#");
    v9 = 0;
    xmldbc_get_wb(0, 0, v18, (int)nptr, 128);
    for ( i = 1; ; ++i )
    {
      v11 = atoi(nptr);
      v12 = i;
      if ( v11 < i )
        break;
      snprintf(v18, 0x100u, "/runtime/services/upnp/inf:%d/WFAWLANConfig1", v12);
      v9 += sub_410824(v18, &ev.s);
    }
  }
  if ( dword_43912C )
  {
    v13 = fopen(dword_43912C, "w");
    v14 = v13;
    if ( v13 )
    {
      fprintf(v13, "%d\n", v9);
      fclose(v14);
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* 0x43aef4 : strcpy  (SINK)                                           */
/* ------------------------------------------------------------------ */
char *strcpy(char *dest, const char *src)
{
  char *d = dest;
  while ( ( *d++ = *src++ ) != 0 )
    ;
  return dest;
}

/* ------------------------------------------------------------------ */
/* 0x4102e0 : sub_4102E0                                               */
/* ------------------------------------------------------------------ */
void __attribute__((noreturn)) sub_4102E0(int status)
{
  puts(
    "Usage: wfanotify [OPTIONS]\n"
    "  -h               show this help message.\n"
    "  -r {root node}   specify the root node of the service.\n"
    "  -m {mac addr}    the MAC address of the sender.\n"
    "  -t {type}        Type of this notify.\n"
    "  -f {file}        Input file.\n"
    "  -o {file}        Output file.");
  exit(status);
}

/* ------------------------------------------------------------------ */
/* 0x4159e4 : xmldbc_get_wb                                            */
/* ------------------------------------------------------------------ */
int xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5)
{
  int v5;         /* $s1 */
  int v9;         /* $s0 */
  __int16 v10;    /* $v0 */

  v5 = -1;
  v9 = sub_41520C(a1);
  if ( v9 >= 0 )
  {
    v10 = (__int16)strlen(a3);
    if ( sub_4152EC(v9, 1, a2, a3, (unsigned short)(v10 + 1)) >= 0 )
    {
      v5 = 0;
      sub_4157F4((unsigned int)v9, a4, a5);
    }
    close(v9);
  }
  return v5;
}

/* ------------------------------------------------------------------ */
/* 0x410824 : sub_410824                                               */
/* ------------------------------------------------------------------ */
int sub_410824(const char *a1, const char *a2)
{
  int v3;             /* $s0 */
  int v5;             /* $s7 */
  char v7[128];       /* [sp+20h] BYREF */
  char v8[128];       /* [sp+A0h] BYREF */
  char v9[256];       /* [sp+120h] BYREF */
  char s[256];        /* [sp+220h] BYREF */
  char v11[256];      /* [sp+320h] BYREF */

  v3 = 0;
  v5 = sloop_uptime();
  while ( 1 )
  {
    snprintf(s, 0x100u, "%s/subscription:%d/host", a1, v3 + 1);
    xmldbc_get_wb(0, 0, s, (int)v11, 256);
    if ( !v11[0] )
      break;
    ++v3;
  }
  while ( v3 )
  {
    snprintf(s, 0x100u, "%s/subscription:%d/timeout", a1, v3);
    xmldbc_get_wb(0, 0, s, (int)v11, 256);
    if ( atoi(v11) < v5 )
    {
      snprintf(s, 0x100u, "%s/subscription:%d", a1, v3);
      xmldbc_del(0, 0, s);
    }
    --v3;
  }
  while ( 1 )
  {
    snprintf(v7, 0x80u, "%s/subscription:%d", a1, v3 + 1);
    snprintf(v9, 0x100u, "%s/host", v7);
    xmldbc_get_wb(0, 0, v9, (int)v8, 128);
    if ( !v8[0] )
      break;
    ++v3;
    sub_41031C(v7, v8, a2);
  }
  return v3;
}

/* ------------------------------------------------------------------ */
/* 0x41aba8 : base64encode                                             */
/* ------------------------------------------------------------------ */
_BYTE *base64encode(unsigned char *a1, int a2, int *a3)
{
  _BYTE *v5;               /* $v0 */
  _BYTE *v6;               /* $s1 */
  unsigned char *v7;     /* $v0 */
  unsigned int v8;         /* $s2 */
  unsigned char *v10;    /* $s3 */
  _BYTE *v11;              /* $a1 */
  unsigned int v12;        /* $s2 */
  int v13;                 /* $a2 */
  int v14;                 /* $v0 */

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
    sub_41A990(v7, v11, 3);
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
    sub_41A990(v7, v11, v13);
  }
  v14 = *a3;
  *v6 = 0;
  return &v6[-v14];
}

/* ------------------------------------------------------------------ */
/* 0x41520c : sub_41520C                                               */
/* ------------------------------------------------------------------ */
int sub_41520C(const char *a1)
{
  int v2;                 /* $v0 */
  int v3;                 /* $s0 */
  bool v4;                /* dc  */
  int result;             /* $v0 */
  struct sockaddr_big addr;   /* [sp+18h] BYREF */

  v2 = socket(1, 2, 0);
  v3 = v2;
  if ( v2 < 0 )
    return -1;
  fcntl(v2, 2, 1);
  if ( !a1 )
    a1 = "/var/run/xmldb_sock";
  addr.sa_family = 1;
  snprintf(addr.sa_data, 0x6Cu, "%s", a1);
  v4 = connect(v3, (const struct sockaddr *)&addr, 0x6Eu) >= 0;
  result = v3;
  if ( !v4 )
  {
    close(v3);
    return -1;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x4152ec : sub_4152EC                                               */
/* ------------------------------------------------------------------ */
int sub_4152EC(int fd, __int16 a2, int a3, const void *a4, unsigned short a5)
{
  ssize_t v7;             /* $v0 */
  int v8;                 /* $v1 */
  ssize_t v9;             /* $v0 */
  struct
  {
    _WORD buf[2];         /* [sp+18h] BYREF */
    int   v12;            /* [sp+1Ch]      */
    int   _pad;           /* keep the 12 bytes that send() transmits */
  } hdr;

  hdr.buf[0] = (_WORD)a2;
  hdr.v12 = a3;
  hdr.buf[1] = a5;
  v7 = send(fd, &hdr, 0xCu, 0x4000);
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
/* 0x4157f4 : sub_4157F4                                               */
/* ------------------------------------------------------------------ */
unsigned int sub_4157F4(unsigned int fd, int a2, unsigned int a3)
{
  unsigned int v3;        /* $s0 */
  int v4;                 /* $s7 */
  ssize_t v12;            /* $v0 */
  fd_set readfds;         /* [sp+20h] BYREF */

  v3 = 0;
  v4 = (int)fd + 1;
  while ( 1 )
  {
    FD_ZERO(&readfds);
    FD_SET((int)fd, &readfds);
    if ( select(v4, &readfds, 0, 0, 0) < 0 )
      continue;
    if ( !FD_ISSET((int)fd, &readfds) )
      continue;
    v12 = read((int)fd, (void *)(a2 + (int)v3), a3 - v3);
    if ( v12 <= 0 )
      break;
    v3 += (unsigned int)v12;
    if ( !*(_BYTE *)(a2 + (int)v3 - 1) )
      break;
    if ( a3 >= v3 )
      break;
  }
  return v3;
}

/* ------------------------------------------------------------------ */
/* 0x41031c : sub_41031C                                               */
/* ------------------------------------------------------------------ */
void sub_41031C(const char *a1, const char *a2, const char *a3)
{
  int v6;                     /* $s3 */
  int v7;                     /* $s0 */
  size_t v8;                  /* $v0 */
  char *v9;                   /* $s1 */
  char *v10;                  /* $v0 */
  __int16 v11;                /* $s3 */
  struct hostent *v12;        /* $v0 */
  int v13;                    /* $s3 */
  int v18;                    /* $a2 */
  int v19;                    /* $s3 */
  size_t v20;                 /* $v0 */
  size_t v21;                 /* $v0 */
  socklen_t optlen;           /* [sp+28h] BYREF */
  int optval;                 /* [sp+2Ch] BYREF */
  struct timeval timeout;     /* [sp+30h] BYREF */
  char v28[64];               /* [sp+38h] BYREF */
  char s[128];                /* [sp+78h] BYREF */
  char v30[128];              /* [sp+F8h] BYREF */
  char nptr[128];             /* [sp+178h] BYREF */
  struct sockaddr_in addr;    /* [sp+1F8h] BYREF */
  fd_set writefds;            /* [sp+278h] BYREF */
  fd_set readfds;             /* readability set reused from the scratch area */
  char v34[512];              /* [sp+2F8h] BYREF */
  char v35[512];              /* [sp+4F8h] BYREF */
  void *buf;                  /* [sp+6F8h] */

  snprintf(s, 0x80u, "%s/uuid", a1);
  xmldbc_get_wb(0, 0, s, (int)v28, 64);
  snprintf(s, 0x80u, "%s/uri", a1);
  xmldbc_get_wb(0, 0, s, (int)v30, 128);
  snprintf(s, 0x80u, "%s/seq", a1);
  xmldbc_get_wb(0, 0, s, (int)nptr, 128);
  v6 = atoi(nptr);
  sprintf(nptr, "%d", v6 + 1);
  v7 = -1;
  xmldbc_set(0, 0, s, nptr);
  v8 = strlen(a3);
  snprintf(
    v35,
    0x200u,
    "NOTIFY %s HTTP/1.1\r\n"
    "HOST: %s\r\n"
    "CONTENT-TYPE: text/xml\r\n"
    "CONTENT-LENGTH: %d\r\n"
    "NT: upnp:event\r\n"
    "NTS: upnp:propchange\r\n"
    "SID: %s\r\n"
    "SEQ: %d\r\n"
    "\r\n",
    v30,
    a2,
    (int)v8,
    v28,
    v6);
  v9 = strdup(a2);
  optlen = 4;
  v10 = strchr(v9, 58);
  if ( !v10 )
    goto LABEL_12;
  *v10 = 0;
  v11 = (__int16)atoi(v10 + 1);
  v7 = socket(2, 2, 6);
  if ( v7 <= 0 )
    goto LABEL_12;
  v12 = gethostbyname(v9);
  if ( !v12 )
    goto LABEL_12;
  addr.sin_family = 2;
  addr.sin_port = (unsigned short)v11;
  memset(addr.sin_zero, 0, sizeof(addr.sin_zero));
  addr.sin_addr.s_addr = **(unsigned int **)v12->h_addr_list;
  v13 = fcntl(v7, 3);
  fcntl(v7, 4, v13 | 0x80);
  if ( !connect(v7, (const struct sockaddr *)&addr, 0x10u) )
    goto LABEL_11;
  if ( *__errno_location() != 150 )
    goto LABEL_12;
  FD_ZERO(&writefds);
  FD_SET(v7, &writefds);
  timeout.tv_sec = 3;
  timeout.tv_usec = 0;
  if ( select(v7 + 1, 0, &writefds, 0, &timeout) <= 0
    || !FD_ISSET(v7, &writefds)
    || getsockopt(v7, 0xFFFF, 4103, &optval, &optlen) < 0
    || optval )
  {
LABEL_12:
    v19 = 0;
  }
  else
  {
LABEL_11:
    v18 = v13;
    v19 = 1;
    fcntl(v7, 4, v18);
  }
  if ( v9 )
    free(v9);
  if ( v19 )
  {
    if ( v7 <= 0 )
      return;
    buf = v35;
    v20 = strlen(v35);
    if ( send(v7, v35, v20, 0) )
    {
      v21 = strlen(a3);
      send(v7, a3, v21, 0);
      FD_ZERO(&readfds);
      FD_SET(v7, &readfds);
      timeout.tv_sec = 3;
      timeout.tv_usec = 0;
      if ( select(v7 + 1, &readfds, 0, 0, &timeout) > 0 )
      {
        memset(v34, 0, sizeof(v34));
        recv(v7, v34, 0x200u, 0);
      }
    }
  }
  close(v7);
}

/* ------------------------------------------------------------------ */
/* 0x4155a4 : xmldbc_del                                               */
/* ------------------------------------------------------------------ */
int xmldbc_del(const char *a1, int a2, const char *a3)
{
  __int16 v4;     /* $v0 */

  v4 = (__int16)strlen(a3);
  return sub_415384(a1, 3u, a2, a3, (unsigned short)(v4 + 1));
}

/* ------------------------------------------------------------------ */
/* 0x41a990 : sub_41A990                                               */
/* ------------------------------------------------------------------ */
int sub_41A990(unsigned char *a1, _BYTE *a2, int a3)
{
  char v3;        /* $v1 */
  int result;     /* $v0 */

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
/* 0x41575c : xmldbc_set                                               */
/* ------------------------------------------------------------------ */
int xmldbc_set(const char *a1, int a2, const char *a3, const char *a4)
{
  __int16 v6;         /* $v0 */
  char s[512];        /* [sp+20h] BYREF */

  snprintf(s, 0x1FFu, "%s %s", a3, a4);
  s[511] = 0;
  v6 = (__int16)strlen(s);
  return sub_415384(a1, 2u, a2, s, (unsigned short)(v6 + 1));
}

/* ------------------------------------------------------------------ */
/* 0x415384 : sub_415384                                               */
/* ------------------------------------------------------------------ */
int sub_415384(const char *a1, unsigned short a2, int a3, const void *a4, unsigned short a5)
{
  int v5;             /* $s1 */
  int v6;             /* $v0 */
  int v7;             /* $s0 */
  __int16 v11[2];     /* [sp+30h] */
  int v12;            /* [sp+34h] */
  const void *v13;    /* [sp+38h] */
  struct
  {
    _BYTE buf[8];     /* [sp+20h] BYREF */
    int   v10;        /* [sp+28h] : 3rd..6th response byte */
  } rsp;

  v5 = -1;
  v12 = a3;
  *(_DWORD *)v11 = a2;
  v13 = a4;
  v6 = sub_41520C(a1);
  v7 = v6;
  if ( v6 >= 0 )
  {
    if ( sub_4152EC(v6, v11[1], v12, v13, a5) >= 0 )
    {
      read(v7, &rsp, 0xCu);
      v5 = rsp.v10;
    }
    close(v7);
  }
  return v5;
}

/* ------------------------------------------------------------------ */
/* 0x419f50 : sloop_uptime   (must_define, link-only)                  */
/* ------------------------------------------------------------------ */
int sloop_uptime(void)
{
  struct sysinfo info;    /* [sp+18h] BYREF */

  sysinfo(&info);
  return (int)info.uptime;
}
