/*
 * Reconstructed source-to-sink path:
 *   login_antihacker -> get_sess_cfg -> xs_fopen
 * plus the taint-closure dependencies and the required linkable stub.
 *
 * Reconstructed from IDA decompile artifacts (m013_cgibin).
 * Control flow, branch order, labels, cleanup paths, source propagation and
 * sink-argument construction are preserved from the decompilation.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>

/* IDA primitive spellings; object-like macros so that "unsigned __int16"
 * and "unsigned __int8" expand to "unsigned short"/"unsigned char". */
#define __int8  char
#define __int16 short

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_55fc9e8ba8da/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int   _DWORD;
typedef unsigned char  _BYTE;
typedef unsigned short _WORD;
typedef unsigned char  _UNKNOWN;

/* glibc/uClibc unlocked getc symbol used by xs_getc (MIPS firmware ABI). */
extern int _fgetc_unlocked(FILE *);

/* Local address type matching the 110-byte AF_UNIX sink address used by the
 * xmldb client transport (2-byte family + 108-byte path). */
typedef struct {
  unsigned short sa_family;
  char           sa_data[108];
} sockaddr_u;

/* ------------------------------------------------------------------ */
/* forward declarations                                               */
/* ------------------------------------------------------------------ */
int login_antihacker(int a1);
int get_sess_cfg(int *a1);
_DWORD *xs_fopen(const char *a1, const char *a2);
int xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5);
int xmldbc_set(const char *a1, int a2, const char *a3, const char *a4);
bool sobj_empty(int a1);
int sobj_xstream_eatwhite(int a1);
int xs_close(_DWORD *ptr);
_DWORD *sobj_new(void);
int sobj_del(_DWORD *ptr);
int sobj_free(_DWORD *a1);
char *sobj_get_string(int a1);
int sobj_xstream_read(int a1, _DWORD *a2, char *a3, int *a4);
unsigned int sub_413DC0(unsigned int fd, int a2, unsigned int a3);
int sub_413810(int a1, __int16 a2, int a3, const void *a4, unsigned __int16 a5);
int sub_41372C(const char *a1);
int sub_4138AC(const char *a1, __int16 a2, int a3, const void *a4, unsigned __int16 a5);
int xs_getc(int *a1);
int xs_ungetc(int a1, int a2);
int sobj_xstream_read_esc(int a1, _DWORD *a2, char *a3, int *a4, char a5);
int sobj_add_char(_DWORD *a1, char a2);
int sub_414EA4(int a1);
int sessioncgi_main(void);

/* ------------------------------------------------------------------ */
/* entry: login_antihacker (0x40a418)                                 */
/* ------------------------------------------------------------------ */
int login_antihacker(int a1)
{
  int result;      // $v0
  int v3;          // $a2
  const char *v4;  // $a2
  char *v5;        // $a3
  char nptr[4];    // [sp+20h] BYREF (10-byte field: nptr + v7 + v8)
  int v7;          // [sp+24h]
  __int16 v8;      // [sp+28h]
  int v9[4];       // [sp+2Ch] BYREF (v9[3] == the $v10 slot)

  get_sess_cfg(v9);
  result = v9[3];
  if ( !v9[3] )
  {
    if ( a1 >= 0 )
    {
      xmldbc_set(0, 0, "/runtime/login_antihacker/login_fail_count", "0");
      v4 = "/runtime/login_antihacker/captcha";
      v5 = "0";
    }
    else
    {
      *(_DWORD *)nptr = 0;
      v7 = 0;
      v8 = 0;
      xmldbc_get_wb(0, 0, "/runtime/login_antihacker/login_fail_count",
                    (int)(unsigned long)nptr, 10);
      v3 = atoi(nptr);
      if ( v3 >= 10 )
      {
        v4 = "/runtime/login_antihacker/captcha";
        v5 = "1";
      }
      else
      {
        sprintf(nptr, "%d", v3 + 1);
        v4 = "/runtime/login_antihacker/login_fail_count";
        v5 = nptr;
      }
    }
    return xmldbc_set(0, 0, v4, v5);
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* get_sess_cfg (0x40a088)                                            */
/* ------------------------------------------------------------------ */
int get_sess_cfg(int *a1)
{
  int result;          // $v0
  void *v3;            // $s1
  void *v4;            // $s0
  int v5;              // $v0
  int v6;              // $v1
  const char *string;  // $v0
  int v8;              // $v0
  int v9;              // $v1
  const char *v10;     // $v0
  int v11;             // $v0
  int v12;             // $v1
  const char *v13;     // $v0
  int v14;             // $v0
  int v15;             // $v1
  const char *v16;     // $v0
  _BYTE v17[8];        // [sp+18h] BYREF

  v3 = (void *)xs_fopen("/var/session/sesscfg", "r");
  result = (int)sobj_new();
  v4 = (void *)result;
  if ( !v3 )
  {
    if ( !result )
      return result;
LABEL_21:
    result = sobj_del(v4);
    if ( !v3 )
      return result;
    return xs_close(v3);
  }
  if ( result )
  {
    sobj_xstream_eatwhite((int)v3);
    sobj_free(v4);
    if ( !sobj_xstream_read((int)v3, v4, 0, (int *)v17) )
      sobj_free(v4);
    v5 = sobj_empty((int)v4);
    v6 = 600;
    if ( !v5 )
    {
      string = (const char *)sobj_get_string((int)v4);
      v6 = atoi(string);
    }
    *a1 = v6;
    sobj_xstream_eatwhite((int)v3);
    sobj_free(v4);
    if ( !sobj_xstream_read((int)v3, v4, 0, (int *)v17) )
      sobj_free(v4);
    v8 = sobj_empty((int)v4);
    v9 = 128;
    if ( !v8 )
    {
      v10 = (const char *)sobj_get_string((int)v4);
      v9 = atoi(v10);
    }
    a1[1] = v9;
    sobj_xstream_eatwhite((int)v3);
    sobj_free(v4);
    if ( !sobj_xstream_read((int)v3, v4, 0, (int *)v17) )
      sobj_free(v4);
    v11 = sobj_empty((int)v4);
    v12 = 16;
    if ( !v11 )
    {
      v13 = (const char *)sobj_get_string((int)v4);
      v12 = atoi(v13);
    }
    a1[2] = v12;
    sobj_xstream_eatwhite((int)v3);
    sobj_free(v4);
    if ( !sobj_xstream_read((int)v3, v4, 0, (int *)v17) )
      sobj_free(v4);
    v14 = sobj_empty((int)v4);
    v15 = 1;
    if ( !v14 )
    {
      v16 = (const char *)sobj_get_string((int)v4);
      v15 = atoi(v16);
    }
    a1[3] = v15;
    goto LABEL_21;
  }
  return xs_close(v3);
}

/* ------------------------------------------------------------------ */
/* xs_fopen (0x416ccc)  -- sink endpoint                              */
/* ------------------------------------------------------------------ */
_DWORD *xs_fopen(const char *a1, const char *a2)
{
  FILE *v2;      // $s1
  _DWORD *result;// $v0
  _DWORD *v4;    // $v0
  _DWORD *v5;    // $s0

  v2 = sink_hook_fopen(a1, a2);
  result = 0;
  if ( v2 )
  {
    v4 = malloc(0x214u);
    v5 = v4;
    if ( v4 )
    {
      memset(v4, 0, 0x214u);
      *v5 = 1;
      v5[1] = (unsigned long)v2;
      return v5;
    }
    else
    {
      fclose(v2);
      return 0;
    }
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* xmldbc_get_wb (0x413fc4)                                           */
/* ------------------------------------------------------------------ */
int xmldbc_get_wb(const char *a1, int a2, const char *a3, int a4, unsigned int a5)
{
  int v8;        // $s0
  int v9;        // $s1
  __int16 v10;   // $v0

  v8 = sub_41372C(a1);
  v9 = -1;
  if ( v8 >= 0 )
  {
    v10 = (__int16)strlen(a3);
    if ( sub_413810(v8, 1, a2, a3, (unsigned __int16)(v10 + 1)) >= 0 )
    {
      sub_413DC0((unsigned int)v8, a4, a5);
      v9 = 0;
    }
    close(v8);
  }
  return v9;
}

/* ------------------------------------------------------------------ */
/* xmldbc_set (0x413d20)                                              */
/* ------------------------------------------------------------------ */
int xmldbc_set(const char *a1, int a2, const char *a3, const char *a4)
{
  __int16 v6;  // $v0
  char s[512]; // [sp+20h] BYREF

  snprintf(s, 0x1FFu, "%s %s", a3, a4);
  s[511] = 0;
  v6 = (__int16)strlen(s);
  return sub_4138AC(a1, 2, a2, s, (unsigned __int16)(v6 + 1));
}

/* ------------------------------------------------------------------ */
/* sobj_empty (0x4148a0)                                              */
/* ------------------------------------------------------------------ */
bool sobj_empty(int a1)
{
  int v1; // $v0

  v1 = 0;
  if ( a1 )
    v1 = *(_DWORD *)(unsigned long)(a1 + 16);
  return v1 == 0;
}

/* ------------------------------------------------------------------ */
/* sobj_xstream_eatwhite (0x4149a8)                                   */
/* ------------------------------------------------------------------ */
int sobj_xstream_eatwhite(int a1)
{
  int v2; // $v0
  int v3; // $s0

  while ( 1 )
  {
    v2 = xs_getc((int *)(unsigned long)a1);
    v3 = v2;
    if ( v2 == -1 )
      break;
    if ( (char)v2 != 32 && (char)v2 != 9 && (char)v2 != 10 && (char)v2 != 13 )
    {
      xs_ungetc(v2, a1);
      return v3;
    }
  }
  return v3;
}

/* ------------------------------------------------------------------ */
/* xs_close (0x416ac4)                                                */
/* ------------------------------------------------------------------ */
int xs_close(_DWORD *ptr)
{
  int result;  // $v0
  FILE *v3;    // $a0

  result = -1;
  if ( ptr )
  {
    if ( *ptr == 1 )
    {
      v3 = (FILE *)(unsigned long)ptr[1];
    }
    else
    {
      if ( *ptr != 3 )
        goto LABEL_8;
      v3 = (FILE *)(unsigned long)ptr[1];
      if ( !v3 )
        goto LABEL_8;
    }
    fclose(v3);
LABEL_8:
    free(ptr);
    return 0;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* sobj_new (0x415fc0)                                                */
/* ------------------------------------------------------------------ */
_DWORD *sobj_new(void)
{
  _DWORD *result; // $v0

  result = malloc(0x18u);
  if ( result )
  {
    result[2] = 0;
    result[3] = 0;
    result[4] = 0;
    result[5] = 0;
    result[1] = (unsigned long)result;
    *result = (unsigned long)result;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* sobj_del (0x414d64)                                                */
/* ------------------------------------------------------------------ */
int sobj_del(_DWORD *ptr)
{
  void *v2; // $a0

  if ( ptr )
  {
    v2 = (void *)(unsigned long)ptr[5];
    if ( v2 )
      free(v2);
    free(ptr);
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* sobj_free (0x414cf8)                                               */
/* ------------------------------------------------------------------ */
int sobj_free(_DWORD *a1)
{
  int result; // $v0
  void *v3;   // $a0

  result = -1;
  if ( a1 )
  {
    v3 = (void *)(unsigned long)a1[5];
    if ( v3 )
      free(v3);
    a1[2] = 0;
    a1[5] = 0;
    a1[3] = 0;
    a1[4] = 0;
    return 0;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* sobj_get_string (0x41480c)                                         */
/* ------------------------------------------------------------------ */
char *sobj_get_string(int a1)
{
  int v1; // $v1

  v1 = 0;
  if ( a1 )
  {
    v1 = *(_DWORD *)(unsigned long)(a1 + 20);
    if ( !v1 )
      return "";
  }
  return (char *)(unsigned long)v1;
}

/* ------------------------------------------------------------------ */
/* sobj_xstream_read (0x415f4c)                                       */
/* ------------------------------------------------------------------ */
int sobj_xstream_read(int a1, _DWORD *a2, char *a3, int *a4)
{
  return sobj_xstream_read_esc(a1, a2, a3, a4, 92);
}

/* ------------------------------------------------------------------ */
/* sub_413DC0 (0x413dc0)                                              */
/* ------------------------------------------------------------------ */
unsigned int sub_413DC0(unsigned int fd, int a2, unsigned int a3)
{
  unsigned int v6;   // bit mask
  int *v7;           // $s1
  unsigned int v8;   // $s0
  int v9;            // $s5
  ssize_t v12;       // $v0
  fd_set readfds;    // [sp+20h] BYREF
  unsigned int *p;
  unsigned int *end;

  v6 = 1u << fd;
  v7 = (int *)&readfds + (fd >> 5);
  v8 = 0;
  v9 = (int)(fd + 1);
  while ( 1 )
  {
    p = (unsigned int *)&readfds;
    end = (unsigned int *)((char *)&readfds + sizeof(readfds));
    do
    {
      *p = 0;
      p++;
    }
    while ( p != end );

    *v7 |= (int)v6;
    if ( !(select(v9, &readfds, 0, 0, 0) < 0) )
    {
      if ( (v6 & (unsigned int)*v7) != 0 )
      {
        v12 = read((int)fd, (void *)(unsigned long)(a2 + (int)v8),
                   a3 - v8);
        if ( v12 <= 0 )
          break;
        v8 += (unsigned int)v12;
        if ( !*(_BYTE *)(unsigned long)(a2 + (int)v8 - 1) )
          break;
        if ( a3 >= v8 )
          break;
      }
    }
  }
  return v8;
}

/* ------------------------------------------------------------------ */
/* sub_413810 (0x413810)                                              */
/* ------------------------------------------------------------------ */
int sub_413810(int a1, __int16 a2, int a3, const void *a4, unsigned __int16 a5)
{
  ssize_t v6;  // $v0
  int v8;      // $v1
  ssize_t v9;  // $v0
  _WORD buf[2];// [sp+18h] BYREF
  int v12;     // [sp+1Ch]
  int v13;     // [sp+20h] (12-byte wire message padding)

  buf[0] = ( _WORD)a2;
  v12 = a3;
  buf[1] = ( _WORD)a5;
  v13 = 0;
  v6 = send(a1, buf, 0xCu, 0x4000);
  v8 = -1;
  if ( v6 > 0 )
  {
    v9 = send(a1, a4, a5, 0x4000);
    v8 = 0;
    if ( v9 <= 0 )
      return -1;
  }
  return v8;
}

/* ------------------------------------------------------------------ */
/* sub_41372C (0x41372c)                                              */
/* ------------------------------------------------------------------ */
int sub_41372C(const char *a1)
{
  int v2;        // $v0
  int v3;        // $s0
  int v4;        // $v0
  int v5;        // $a0
  sockaddr_u addr;// [sp+18h] BYREF

  v2 = socket(1, 2, 0);
  v3 = v2;
  if ( v2 < 0 )
    return -1;
  fcntl(v2, 2, 1);
  if ( !a1 )
    a1 = "/var/run/xmldb_sock";
  addr.sa_family = 1;
  snprintf(addr.sa_data, 0x6Cu, "%s", a1);
  v4 = connect(v3, (struct sockaddr *)&addr, 0x6Eu);
  v5 = v3;
  if ( v4 < 0 )
  {
    v3 = -1;
    close(v5);
  }
  return v3;
}

/* ------------------------------------------------------------------ */
/* sub_4138AC (0x4138ac)                                              */
/* ------------------------------------------------------------------ */
int sub_4138AC(const char *a1, __int16 a2, int a3, const void *a4, unsigned __int16 a5)
{
  int v8;        // $s1
  int v9;        // $s0
  _BYTE buf[12]; // [sp+20h] BYREF (8-byte buf + v12 slot)

  v8 = sub_41372C(a1);
  v9 = -1;
  if ( v8 >= 0 )
  {
    v9 = -1;
    if ( sub_413810(v8, a2, a3, a4, a5) >= 0 )
    {
      read(v8, buf, 0xCu);
      v9 = *(int *)(buf + 8);
    }
    close(v8);
  }
  return v9;
}

/* ------------------------------------------------------------------ */
/* xs_getc (0x416924)                                                 */
/* ------------------------------------------------------------------ */
int xs_getc(int *a1)
{
  int v2;            // $v0
  bool v3;           // dc
  int v4;            // $v0
  int v5;            // $a1
  int v6;            // $v1
  FILE *v7;          // $a0
  char *v8;          // $a1
  char *v9;          // $v0
  int (*v10)(FILE *);// $t9
  FILE *v12;         // $a0
  char *IO_write_base;// $v1
  int v14;           // $v0
  unsigned int v15;  // $a0

  if ( !a1 )
    return -1;
  v2 = a1[132];
  v3 = v2 == 0;
  v4 = v2 - 1;
  if ( !v3 )
  {
    a1[132] = v4;
    return *((unsigned __int8 *)a1 + v4 + 16);
  }
  v6 = *a1;
  if ( *a1 == 2 )
  {
    v15 = (unsigned int)a1[2];
    if ( v15 < (unsigned int)a1[3] )
    {
      v5 = *(unsigned __int8 *)(unsigned long)(a1[1] + (int)v15);
      a1[2] = (int)(v15 + 1);
      return v5;
    }
    return -1;
  }
  if ( v6 == 3 )
  {
    v5 = -1;
    if ( a1[2] <= 0 )
      return v5;
    v12 = (FILE *)(unsigned long)a1[1];
    if ( v12->_lock )
    {
      IO_write_base = v12->_IO_write_base;
      if ( IO_write_base < v12->_IO_write_end )
      {
        v5 = (unsigned __int8)*IO_write_base;
        v12->_IO_write_base = IO_write_base + 1;
        goto LABEL_21;
      }
      v14 = _fgetc_unlocked(v12);
    }
    else
    {
      v14 = fgetc(v12);
    }
    v5 = v14;
    if ( v14 == -1 )
    {
      a1[2] = 0;
      return v5;
    }
LABEL_21:
    --a1[2];
    return v5;
  }
  v5 = -1;
  if ( v6 == 1 )
  {
    v7 = (FILE *)(unsigned long)a1[1];
    if ( v7->_lock )
    {
      v8 = v7->_IO_write_base;
      v9 = v8 + 1;
      if ( v8 < v7->_IO_write_end )
      {
        v5 = (unsigned __int8)*v8;
        v7->_IO_write_base = v9;
        return v5;
      }
      v10 = _fgetc_unlocked;
    }
    else
    {
      v10 = fgetc;
    }
    return v10(v7);
  }
  return v5;
}

/* ------------------------------------------------------------------ */
/* xs_ungetc (0x416830)                                               */
/* ------------------------------------------------------------------ */
int xs_ungetc(int a1, int a2)
{
  unsigned int v2; // $v1

  if ( !a2 )
    return -1;
  if ( a1 != -1 )
  {
    v2 = *(_DWORD *)(unsigned long)(a2 + 528);
    if ( v2 < 0x200 )
    {
      *(_DWORD *)(unsigned long)(a2 + 528) = v2 + 1;
      *(_BYTE *)(unsigned long)(a2 + (int)v2 + 16) = ( _BYTE)a1;
      return a1;
    }
    return -1;
  }
  return a1;
}

/* ------------------------------------------------------------------ */
/* sobj_xstream_read_esc (0x415cc4)                                   */
/* ------------------------------------------------------------------ */
int sobj_xstream_read_esc(int a1, _DWORD *a2, char *a3, int *a4, char a5)
{
  int v8;      // $s3
  int i;       // $s1
  int v10;     // $a0
  _DWORD *v11; // $a0
  int v12;     // $s0
  unsigned int v13; // $v0
  int v14;     // $v0
  int v15;     // $v1
  int v16;     // $v1
  int v17;     // $a0
  char *v18;   // $v0
  _DWORD *v19; // $a0
  int v20;     // $v0

  v8 = 0;
  for ( i = -1; ; i = 0 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        v12 = xs_getc((int *)(unsigned long)a1);
        v10 = 0;
        if ( v12 == -1 )
          goto LABEL_45;
        v10 = 1;
        if ( !v12 )
          goto LABEL_45;
        if ( i >= 0 )
          break;
        i = 34;
        if ( v12 != 34 )
        {
          i = 39;
          if ( v12 != 39 )
          {
            v15 = v12 << 24;
            goto LABEL_30;
          }
        }
      }
      if ( !i )
        break;
      if ( v8 )
      {
        if ( v12 == 114 )
        {
          v12 = 13;
        }
        else
        {
          if ( v12 != 116 )
          {
            v11 = a2;
            if ( v12 == 110 )
              v12 = 10;
            goto LABEL_16;
          }
          v12 = 9;
        }
        v11 = a2;
LABEL_16:
        v8 = 0;
        if ( sobj_add_char(v11, (char)v12) < 0 )
        {
          v10 = 1;
          goto LABEL_45;
        }
      }
      else if ( a5 && v12 == a5 )
      {
        v8 = 1;
      }
      else
      {
        v10 = 0;
        if ( v12 == i )
        {
          i = v12;
          v13 = (unsigned int)a2[2] | 1;
LABEL_28:
          a2[2] = v13;
          goto LABEL_45;
        }
        v14 = sobj_add_char(a2, (char)v12);
        v10 = 1;
        if ( v14 < 0 )
          goto LABEL_45;
      }
    }
    if ( v12 == 34 || (v15 = v12 << 24, v12 == 39) )
    {
      xs_ungetc(v12, a1);
      v10 = 0;
      v13 = (unsigned int)a2[2] & 0xFFFFFFFEu;
      goto LABEL_28;
    }
LABEL_30:
    v16 = v15 >> 24;
    if ( v16 == 32 || v16 == 9 || v16 == 10 || v16 == 13 )
      break;
    v18 = a3;
    if ( a3 )
    {
      while ( 1 )
      {
        v17 = *v18++;
        if ( !v17 )
          break;
        if ( v17 == v16 )
          goto LABEL_37;
      }
      v19 = a2;
    }
    else
    {
      v19 = a2;
    }
    v20 = sobj_add_char(v19, (char)v12);
    v10 = 1;
    if ( v20 < 0 )
      goto LABEL_40;
  }
LABEL_37:
  v10 = 0;
  a2[2] &= ~1u;
LABEL_40:
  i = 0;
LABEL_45:
  if ( a4 )
    *a4 = i;
  return v10 == 0 ? v12 : 0;
}

/* ------------------------------------------------------------------ */
/* sobj_add_char (0x415148)                                           */
/* ------------------------------------------------------------------ */
int sobj_add_char(_DWORD *a1, char a2)
{
  int v4; // $v1
  int v5; // $a1
  int v6; // $v0

  if ( !a1 || (a1[3] == a1[4] && sub_414EA4((int)(unsigned long)a1) < 0) )
    return -1;
  v4 = (int)a1[4];
  v5 = 0;
  *(_BYTE *)(unsigned long)(a1[5] + (unsigned int)v4) = ( _BYTE)a2;
  v6 = (int)a1[5];
  a1[4] = (unsigned int)(v4 + 1);
  *(_BYTE *)(unsigned long)(v6 + v4 + 1) = 0;
  return v5;
}

/* ------------------------------------------------------------------ */
/* sub_414EA4 (0x414ea4) -- buffer growth helper of sobj_add_char      */
/* ------------------------------------------------------------------ */
int sub_414EA4(int a1)
{
  void *v2; // $a0
  int v3;   // $a1
  int v4;   // $v1

  if ( !a1 )
    return -1;
  v2 = *(void **)(unsigned long)(a1 + 20);
  if ( v2 )
  {
    v3 = *(_DWORD *)(unsigned long)(a1 + 12);
    *(_DWORD *)(unsigned long)(a1 + 12) = v3 + 32;
    *(_DWORD *)(unsigned long)(a1 + 20) = (unsigned int)(unsigned long)realloc(v2, (size_t)(v3 + 33));
  }
  else
  {
    *(_DWORD *)(unsigned long)(a1 + 12) = 32;
    *(_DWORD *)(unsigned long)(a1 + 20) = (unsigned int)(unsigned long)malloc(0x21u);
  }
  v4 = 0;
  if ( !*(_DWORD *)(unsigned long)(a1 + 20) )
    return -1;
  return v4;
}

/* ------------------------------------------------------------------ */
/* sessioncgi_main (0x40b934) -- linkable body (minimal stub)         */
/* ------------------------------------------------------------------ */
int sessioncgi_main(void)
{
  /* Dispatcher caller of login_antihacker; not part of the reconstructed
     source-to-sink slice.  Minimal linkable body. */
  return 0;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: _fgetc_unlocked */
int _fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}
