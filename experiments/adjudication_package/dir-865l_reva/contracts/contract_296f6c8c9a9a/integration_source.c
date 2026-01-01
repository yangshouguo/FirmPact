/*
 * Reconstruction of the bounded source-to-sink path:
 *   cgibin_fill_http_content_len (0x403540)  ->  strcat (0x447150)
 *
 * Entry : cgibin_fill_http_content_len
 * Sink  : strcat
 *
 * Faithful re-materialisation of the decompiled control/data flow.  The
 * `sobj` object family is reconstructed with the original 0x18-byte layout
 * (self/self, field8, capacity(+0xC), length(+0x10), buffer(+0x14)) so that
 * every offset access in the decompile is preserved verbatim.
 *
 * The sink (`strcat`) has no IDA decompile (export-type: disassembly-fallback,
 * body `.extern strcat`); it is the standard C library strcat and is defined
 * here with its canonical implementation.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/types.h>

typedef unsigned int _DWORD;

/* ------------------------------------------------------------------ */
/* Global storage referenced by the path (firmware global symbols).    */
/* ------------------------------------------------------------------ */

/* Fallback empty string returned by sobj_get_string / sobj_strncasecmp
   when a sobj has no backing buffer. */
char byte_433DC0[1] = { 0 };

/* ------------------------------------------------------------------ */
/* sobj object layout (matches the 0x18-byte allocation in sobj_new).  */
/* ------------------------------------------------------------------ */

typedef struct sobj
{
  void   *self0;   /* +0x00 */
  void   *self1;   /* +0x04 */
  _DWORD  field8;  /* +0x08 */
  _DWORD  cap;     /* +0x0C : capacity        */
  _DWORD  len;     /* +0x10 : length          */
  char   *buf;     /* +0x14 : backing buffer  */
} sobj;

/* ------------------------------------------------------------------ */
/* sobj_new (0x420d04)                                                 */
/* ------------------------------------------------------------------ */

static sobj *sobj_new(void)
{
  sobj *s; // [sp+18h]

  /* 0x18 bytes on the 32-bit target ABI; sizeof keeps the object
     self-consistent when the reconstruction is built for another host. */
  s = (sobj *)malloc(sizeof(sobj));
  if ( s )
  {
    memset(s, 0, sizeof(sobj));
    s->self1 = (void *)s;
    s->self0 = s->self1;
  }
  return s;
}

/* ------------------------------------------------------------------ */
/* sub_420E5C (0x420e5c)  -- grow the backing buffer by 32 bytes       */
/* ------------------------------------------------------------------ */

static int sub_420E5C(sobj *a1)
{
  if ( !a1 )
    return -1;
  if ( a1->buf )
  {
    a1->cap += 32;
    a1->buf = (char *)realloc(a1->buf, a1->cap + 1);
  }
  else
  {
    a1->cap = 32;
    a1->buf = (char *)malloc(a1->cap + 1);
  }
  if ( a1->buf )
    return 0;
  else
    return -1;
}

/* ------------------------------------------------------------------ */
/* sobj_add_char (0x420fd0)                                            */
/* ------------------------------------------------------------------ */

static int sobj_add_char(sobj *a1, char a2)
{
  int v2; // $a0

  if ( !a1 )
    return -1;
  if ( a1->cap == a1->len && sub_420E5C(a1) < 0 )
    return -1;
  v2 = a1->len;
  a1->buf[v2] = a2;
  a1->len = v2 + 1;
  a1->buf[a1->len] = 0;
  return 0;
}

/* ------------------------------------------------------------------ */
/* sobj_add_string (0x4210ec)                                          */
/* ------------------------------------------------------------------ */

static int sobj_add_string(sobj *a1, const char *a2)
{
  size_t v3; // [sp+18h]

  if ( !a1 )
    return -1;
  if ( !a2 )
    return 0;
  v3 = strlen(a2);
  if ( !v3 )
    return 0;
  while ( a1->cap - a1->len < v3 )
  {
    if ( sub_420E5C(a1) < 0 )
      return -1;
  }
  strcpy(a1->buf + a1->len, a2);
  a1->len += v3;
  return 0;
}

/* ------------------------------------------------------------------ */
/* sobj_get_length (0x4221ac)                                          */
/* ------------------------------------------------------------------ */

static int sobj_get_length(sobj *a1)
{
  if ( a1 )
    return a1->len;
  else
    return 0;
}

/* ------------------------------------------------------------------ */
/* sobj_get_string (0x421504)                                          */
/* ------------------------------------------------------------------ */

static char *sobj_get_string(sobj *a1)
{
  if ( !a1 )
    return 0;
  if ( a1->buf )
    return a1->buf;
  else
    return byte_433DC0;
}

/* ------------------------------------------------------------------ */
/* sobj_strncasecmp (0x422960)                                         */
/* ------------------------------------------------------------------ */

static int sobj_strncasecmp(sobj *a1, const char *a2, size_t a3)
{
  const char *v4; // [sp+20h]

  if ( !a1 )
    return -1;
  if ( a1->buf )
    v4 = a1->buf;
  else
    v4 = byte_433DC0;
  return strncasecmp(v4, a2, a3);
}

/* ------------------------------------------------------------------ */
/* sobj_free (0x421e14)  -- reset contents, object itself preserved    */
/* ------------------------------------------------------------------ */

static int sobj_free(sobj *a1)
{
  if ( !a1 )
    return -1;
  if ( a1->buf )
    free(a1->buf);
  a1->buf = 0;
  a1->cap = 0;
  a1->len = 0;
  a1->field8 = 0;
  return 0;
}

/* ------------------------------------------------------------------ */
/* sobj_del (0x420db0)                                                 */
/* ------------------------------------------------------------------ */

static void sobj_del(sobj *a1)
{
  if ( a1 )
  {
    if ( a1->buf )
      free(a1->buf);
    free(a1);
  }
}

/* ------------------------------------------------------------------ */
/* sub_403418 (0x403418)  -- split one header line into a sobj         */
/* ------------------------------------------------------------------ */

static char *sub_403418(char *a1, sobj *a2)
{
  char v3;  // [sp+18h]
  char *v4; // [sp+1Ch]

  v4 = a1;
  if ( !*a1 )
    return 0;
  sobj_free(a2);
  do
  {
    if ( !*v4 )
      break;
    v3 = *v4++;
    if ( v3 != 10 && v3 != 13 )
      sobj_add_char(a2, v3);
  }
  while ( v3 != 10 );
  return v4;
}

/* ------------------------------------------------------------------ */
/* Sink: strcat (0x447150)                                             */
/* ------------------------------------------------------------------ */

#undef strcat
char *strcat(char *dest, const char *src)
{
  char *ret = dest;

  while ( *dest )
    ++dest;
  while ( ( *dest++ = *src++ ) != 0 )
    ;
  return ret;
}

/* ------------------------------------------------------------------ */
/* cgibin_fill_http_content_len (0x403540)  -- path entry              */
/* ------------------------------------------------------------------ */

int cgibin_fill_http_content_len(char *a1, size_t a2)
{
  int v2;              // $s0
  int length;          // $v0
  const char *string;  // $v0
  int v5;              // $v0
  const char *v6;      // $v0
  char *v8;            // [sp+18h]
  int v9;              // [sp+1Ch]
  int i;               // [sp+20h]
  int v11;             // [sp+24h]
  sobj *v12;           // [sp+28h]
  sobj *v13[16];       // [sp+2Ch]
  _DWORD v14[9];       // [sp+6Ch] BYREF

  v11 = 16;
  v9 = 0;
  memset(v14, 0, 32);
  if ( !*a1 )
    return -1;
  for ( i = 0; i < v11; ++i )
    v13[i] = 0;
  v12 = sobj_new();
  if ( v12 )
  {
    v8 = a1;
    for ( i = 0; v8 && i < v11; ++i )
    {
      v2 = i;
      v13[v2] = sobj_new();
      if ( !v13[i] )
      {
        v9 = -1;
        break;
      }
      v8 = sub_403418(v8, v13[i]);
      if ( !sobj_get_length(v13[i]) )
        break;
    }
    if ( v9 >= 0 )
    {
      sobj_add_string(v12, v8);
      memset(a1, 0, a2);
      for ( i = 0; i < v11 && v13[i] && sobj_get_length(v13[i]); ++i )
      {
        if ( sobj_strncasecmp(v13[i], "CONTENT-LENGTH", 14) )
        {
          string = (const char *)sobj_get_string(v13[i]);
          strcat(a1, string);
          strcat(a1, "\r\n");
        }
        else
        {
          length = sobj_get_length(v12);
          sprintf((char *)v14, "CONTENT-LENGTH: %d \r\n", length);
          strcat(a1, (const char *)v14);
          ++v9;
        }
      }
      if ( !v9 )
      {
        v5 = sobj_get_length(v12);
        sprintf((char *)v14, "CONTENT-LENGTH: %d \r\n", v5);
        strcat(a1, (const char *)v14);
      }
      strcat(a1, "\r\n");
      v6 = (const char *)sobj_get_string(v12);
      strcat(a1, v6);
      v9 = 0;
    }
  }
  else
  {
    v9 = -1;
  }
  for ( i = 0; i < v11; ++i )
  {
    if ( v13[i] )
      sobj_del(v13[i]);
  }
  if ( v12 )
    sobj_del(v12);
  return v9;
}

/* ------------------------------------------------------------------ */
/* soapcgi_main (0x416754)  -- link-only caller stub                   */
/* ------------------------------------------------------------------ */

int soapcgi_main(void)
{
  return -1;
}
