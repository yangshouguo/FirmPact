/*
 * Reconstruction of the bounded source-to-sink path.
 *   contract : contract_a53383540e1e
 *   entry    : cgibin_fill_http_content_len @ 0x405838
 *   sink     : sprintf                       @ 0x43ad94  (libc, <stdio.h>)
 *
 * All functions in the path / taint-closure are reconstructed from their IDA
 * decompile.  Semantics (control flow, branch order, buffer handling, source
 * propagation, sink-argument construction) are preserved; no checks, cleanup
 * paths, or sink arguments have been removed.
 *
 * sobj layout (field offsets from decompile, byte offsets):
 *   +0x00  next
 *   +0x04  prev
 *   +0x08  pos
 *   +0x0C  cap
 *   +0x10  len
 *   +0x14  buf
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stddef.h>

typedef struct sobj {
  struct sobj *next;   /* +0x00 */
  struct sobj *prev;   /* +0x04 */
  int pos;             /* +0x08 */
  int cap;             /* +0x0C */
  int len;             /* +0x10 */
  char *buf;           /* +0x14 */
} sobj_t;

/* ------------------------------------------------------------------ *
 * taint-closure callees
 * ------------------------------------------------------------------ */

/* sub_4167F4 @ 0x4167F4 : grow the internal buffer of a sobj */
int sub_4167F4(sobj_t *a1)
{
  void *v2; // $a0
  int v3;   // $a1
  int result; // $v0

  if ( !a1 )
    return -1;
  v2 = a1->buf;
  if ( v2 )
  {
    v3 = a1->cap;
    a1->cap = v3 + 32;
    a1->buf = (char *)realloc(v2, v3 + 33);
  }
  else
  {
    a1->cap = 32;
    a1->buf = (char *)malloc(0x21u);
  }
  result = 0;
  if ( !a1->buf )
    return -1;
  return result;
}

/* sobj_new @ 0x41763C */
sobj_t *sobj_new(void)
{
  sobj_t *result; // $v0

  result = (sobj_t *)malloc(sizeof(sobj_t));
  if ( result )
  {
    result->pos = 0;
    result->cap = 0;
    result->len = 0;
    result->buf = 0;
    result->prev = result;
    result->next = result;
  }
  return result;
}

/* sobj_del @ 0x4166D0 */
void sobj_del(sobj_t *ptr)
{
  void *v2; // $a0

  if ( ptr )
  {
    v2 = ptr->buf;
    if ( v2 )
      free(v2);
    free(ptr);
  }
}

/* sobj_free @ 0x416670 */
int sobj_free(sobj_t *a1)
{
  int result; // $v0
  void *v3;   // $a0

  result = -1;
  if ( a1 )
  {
    v3 = a1->buf;
    if ( v3 )
      free(v3);
    a1->pos = 0;
    result = 0;
    a1->buf = 0;
    a1->cap = 0;
    a1->len = 0;
  }
  return result;
}

/* sobj_add_char @ 0x416A74 */
int sobj_add_char(sobj_t *a1, char a2)
{
  int v3;     // $v0
  int v4;     // $a0
  int result; // $v0
  int v6;     // $v1
  char *v7;   // $a0
  char v8;    // [sp+1Bh] [-5h]

  if ( !a1 )
    return -1;
  if ( a1->cap == a1->len )
  {
    v8 = a2;
    v3 = sub_4167F4(a1);
    a2 = v8;
    if ( v3 < 0 )
      return -1;
  }
  v4 = a1->len;
  result = 0;
  v6 = v4 + 1;
  a1->buf[v4] = a2;
  v7 = a1->buf;
  a1->len = v6;
  v7[v6] = 0;
  return result;
}

/* sobj_add_string @ 0x416878 */
int sobj_add_string(sobj_t *a1, const char *a2)
{
  size_t v3;        // $v0
  const char *v4;   // $a1
  unsigned int v5;  // $s1
  int result;       // $v0
  int v7;           // $v0
  int v9;           // $v0
  char *srca;       // [sp+18h] [-Ch]

  if ( !a1 )
    return -1;
  if ( !a2 )
    return 0;
  v3 = strlen(a2);
  v4 = a2;
  v5 = (unsigned int)v3;
  if ( !v3 )
    return 0;
  while ( 1 )
  {
    v9 = a1->len;
    if ( (unsigned int)(a1->cap - v9) >= v5 )
      break;
    srca = (char *)v4;
    v7 = sub_4167F4(a1);
    v4 = srca;
    if ( v7 < 0 )
      return -1;
  }
  strcpy(a1->buf + v9, v4);
  result = 0;
  a1->len += v5;
  return result;
}

/* sobj_get_length @ 0x416278 */
int sobj_get_length(sobj_t *a1)
{
  int result; // $v0

  result = 0;
  if ( a1 )
    return a1->len;
  return result;
}

/* sobj_get_string @ 0x416204 */
const char *sobj_get_string(sobj_t *a1)
{
  const char *result; // $v0

  result = 0;
  if ( a1 )
  {
    result = a1->buf;
    if ( !result )
      return "";
  }
  return result;
}

/* sobj_strncasecmp @ 0x41643C */
int sobj_strncasecmp(sobj_t *a1, const char *a2, size_t a3)
{
  const char *v4; // $a0

  if ( !a1 )
    return -1;
  v4 = a1->buf;
  if ( !v4 )
    v4 = "";
  return strncasecmp(v4, a2, a3);
}

/* ------------------------------------------------------------------ *
 * entry : source-to-sink function
 * ------------------------------------------------------------------ */

/* cgibin_fill_http_content_len @ 0x405838
 *
 * Parses the header block in `s`, accumulates header lines into sobj objects,
 * rebuilds the header into caller-supplied buffer `s` (bounded by `n`), and
 * emits a "CONTENT-LENGTH: %d \r\n" line via sprintf (the sink) when the input
 * did not already carry one.
 */
int cgibin_fill_http_content_len(char *s, size_t n)
{
  int v4;             // $s5
  sobj_t **v5;        // $s1
  int *v6;            // $v0
  sobj_t *v7;         // $s2
  sobj_t **v8;        // $s7
  char *v9;           // $s5
  sobj_t *v10;        // $s6
  int v11;            // $v0
  sobj_t *v12;        // $s5
  int length;         // $v0
  int v14;            // $s6
  char *v15;          // $a0
  const char *v16;    // $a1
  const char *string; // $v0
  sobj_t **v18;       // $s3
  int v19;            // $v0
  const char *v20;    // $v0
  sobj_t *v21;        // $a0
  int result;         // $v0
  size_t v24;         // $a2
  char sa[32];        // [sp+18h] [-60h] BYREF
  sobj_t *v26[16];    // [sp+38h] [-40h] BYREF (16 x 32-bit slots)
  int vars0;          // [sp+78h] [+0h] BYREF

  v4 = -1;
  memset(sa, 0, sizeof(sa));
  v5 = v26;
  if ( !*s )
    return v4;
  v6 = (int *)v26;
  do
    *v6++ = 0;
  while ( v6 != &vars0 );
  v7 = sobj_new();
  if ( v7 )
  {
    v8 = v26;
    v9 = s;
    do
    {
      if ( !v9 || v8 == (sobj_t **)&vars0 )
        break;
      v10 = sobj_new();
      *v8 = v10;
      if ( !v10 )
        goto LABEL_27;
      if ( *v9 )
      {
        sobj_free(v10);
        while ( 1 )
        {
          v11 = (char)*v9;
          if ( !*v9 )
            break;
          ++v9;
          if ( v11 == 10 )
            break;
          if ( v11 != 13 )
            sobj_add_char(v10, v11);
        }
      }
      else
      {
        v9 = 0;
      }
      ++v8;
    }
    while ( sobj_get_length(v10) );
    v14 = 0;
    sobj_add_string(v7, v9);
    v24 = n;
    v18 = v26;
    memset(s, 0, v24);
    do
    {
      v12 = *v18;
      if ( !*v18 || !sobj_get_length(*v18) )
        break;
      if ( sobj_strncasecmp(v12, "CONTENT-LENGTH", 14) )
      {
        string = sobj_get_string(v12);
        strcat(s, string);
        v15 = s;
        v16 = "\r\n";
      }
      else
      {
        ++v14;
        length = sobj_get_length(v7);
        sprintf(sa, "CONTENT-LENGTH: %d \r\n", length);
        v15 = s;
        v16 = sa;
      }
      ++v18;
      strcat(v15, v16);
    }
    while ( v18 != (sobj_t **)&vars0 );
    if ( !v14 )
    {
      v19 = sobj_get_length(v7);
      sprintf(sa, "CONTENT-LENGTH: %d \r\n", v19);
      strcat(s, sa);
    }
    v4 = 0;
    strcat(s, "\r\n");
    v20 = sobj_get_string(v7);
    strcat(s, v20);
  }
  else
  {
LABEL_27:
    v4 = -1;
  }
  do
  {
    v21 = *v5;
    if ( *v5++ != 0 )
      sobj_del(v21);
  }
  while ( v5 != (sobj_t **)&vars0 );
  result = v4;
  if ( v7 )
  {
    sobj_del(v7);
    return v4;
  }
  return result;
}

/* ------------------------------------------------------------------ *
 * link-only caller (must_define): minimal linkable body.
 * Does not fabricate success on the path; returns failure.
 * ------------------------------------------------------------------ */

/* soapcgi_main @ 0x40E8BC */
int soapcgi_main(void)
{
  return -1;
}
