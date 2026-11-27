/*
 * Reconstruction for contract contract_5f36ee7fb8a9
 *
 * Source-to-sink path:
 *   auth_check_time (0x4079d8)  [entry]
 *     -> update_logout_list (0x4071dc)
 *       -> free (0x1006ef94)  [sink]
 *
 * Reconstructed from the IDA decompilation export of m006_httpd.
 *
 * NOTE on the sink: `free` is an imported libc symbol in the export
 * ("export-type: disassembly-fallback", "fallback-reason: decompile returned
 * None"); there is no firmware body to reconstruct. It is therefore supplied
 * by <stdlib.h> (declaration only) and its callsite inside update_logout_list
 * is preserved exactly as decompiled. Defining a local body would (a) fabricate
 * semantics that do not exist in the firmware and (b) replace the real sink.
 */

/* IDA emits __fastcall as a generic register-arg convention annotation. On the
 * mips_o32 target it is not a keyword; neutralize it so the file is portable. */
#define __fastcall

typedef unsigned char _BYTE;
typedef unsigned int  _DWORD;

#include <stdlib.h>   /* malloc, free, atoi */
#include <string.h>   /* memcmp */
#include <signal.h>   /* signal */

/* runtime helper provided by the firmware image (external) */
char *nvram_safe_get(const char *name);

/* ---- global storage touched by the path ---- */
int   dword_10007330;   /* head of the logout-key record, read back as int[5]
                           (s2[0..3] plus the byte at offset 16) */
int   dword_10000110;   /* number of populated loginList entries */
void *loginList[128];   /* login-session table; each entry is 3 pointers wide */
int   auth_count;       /* periodic auth counter (BSS, zero-initialized) */

int  __fastcall update_logout_list(int *s2, int a2, char a3);
void __fastcall auth_check_time(int a1);

void __fastcall auth_check_time(int a1)
{
  const char *v1; // $a0
  int v2; // $a3

  v1 = (const char *)nvram_safe_get("http_timeout_value");
  v2 = 36;
  if ( *v1 )
    v2 = 12 * atoi(v1);
  if ( auth_count == v2 )
  {
    update_logout_list(&dword_10007330, 2, 1);
    update_logout_list(&dword_10007330, 4, 1);
    auth_count = 1;
  }
  else
  {
    ++auth_count;
  }
  signal(14, auth_check_time);
}

int __fastcall update_logout_list(int *s2, int a2, char a3)
{
  const void *v5; // $s6
  const void **v6; // $s1
  int v7; // $s4
  int v8; // $s0
  const void **v9; // $v1
  int v10; // $s2
  int result; // $v0
  _DWORD *v12; // $v0
  int v13; // $v1
  int v14; // $a1
  int v15; // $a0
  int v16; // $v1
  int v17; // $a0

  v5 = (const void *)a3;
  v6 = 0;
  v7 = 0;
  v8 = 0;
  if ( dword_10000110 > 0 )
  {
    v9 = (const void **)&loginList;
    v10 = dword_10000110;
    while ( 1 )
    {
      v6 = v9;
      if ( *v9 )
      {
        if ( !memcmp(*v9, s2, 0x11u) )
          break;
      }
      ++v8;
      v9 = v6 + 3;
      if ( v8 >= v10 )
        goto LABEL_6;
    }
    v7 = 1;
  }
LABEL_6:
  switch ( a2 )
  {
    case 0:
      if ( v7 )
        goto LABEL_10;
      v12 = malloc(0x12u);
      *v6 = v12;
      v13 = *s2;
      v14 = s2[1];
      *v12 = *s2;
      *v12 = v13;
      v12[1] = v14;
      v15 = s2[2];
      v12[1] = v14;
      v12[2] = v15;
      v16 = s2[3];
      v12[2] = v15;
      v12[3] = v16;
      v17 = dword_10000110 + 1;
      *((_BYTE *)v12 + 16) = *((_BYTE *)s2 + 16);
      result = -1;
      dword_10000110 = v17;
      break;
    case 1:
      if ( !v7 )
        goto LABEL_10;
      result = (int)v6[2];
      break;
    case 2:
      result = -1;
      if ( !v7 )
        goto LABEL_10;
      v6[2] = v5;
      break;
    case 3:
      result = -1;
      if ( v7 )
        result = (int)v6[1];
      break;
    case 4:
      result = -1;
      if ( !v7 )
        goto LABEL_10;
      v6[1] = v5;
      break;
    case 5:
      if ( v7 )
        free((void *)*v6);
      v6[2] = 0;
      v6[1] = 0;
      goto LABEL_10;
    default:
LABEL_10:
      result = -1;
      break;
  }
  return result;
}


/* NVRAM key/value table backing nvram_safe_get. This is firmware BSS/global
 * storage outside the source-to-sink slice; only the shape needed by the
 * lookup loop below (name/value string pairs, NULL-terminated) is declared. */
typedef struct {
  const char *name;
  const char *value;
} nvram_entry_t;

static nvram_entry_t nvram_store[] = {
  { 0, 0 }
};

/* firmfuzz: reconstructed bodies backfilled from cache for: nvram_safe_get */
char *nvram_safe_get(const char *name)
{
  int i;
  for ( i = 0; nvram_store[i].name; ++i )
    if ( strcmp(nvram_store[i].name, name) == 0 )
      return (char *)nvram_store[i].value;
  return (char *)"";
}
