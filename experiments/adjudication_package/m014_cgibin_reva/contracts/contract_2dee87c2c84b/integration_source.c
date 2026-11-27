/*
 * Reconstruction for contract_2dee87c2c84b
 *   entry_function : sub_408170 (0x408170)
 *   sink_function  : fopen      (0x43C050, external libc: ".extern fopen")
 *
 * Source-to-sink slice: sub_408170 -> fopen (per-iteration "w+" fopen of the
 * SEAMA "dev=" target path), together with the sobj container taint closure
 * (sobj_new / sobj_add_string / sobj_get_string / sobj_get_length / sobj_del /
 * sub_416D64).
 *
 * The reconstructed bodies preserve the original control flow, data flow,
 * required labels (LABEL_16, LABEL_61), cleanup path, and sink-argument
 * construction. Decompiler register annotations are dropped; ABI-visible
 * argument order and counts are preserved. `__fastcall` on MIPS o32 is a
 * no-op and is represented as plain calls.
 *
 * fopen is an imported libc symbol in the firmware (disassembly-fallback:
 * ".extern fopen") -- it is not defined here so that the sink remains the
 * genuine libc entry point rather than a fake stub.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/time.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_2dee87c2c84b/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int  _DWORD;
typedef unsigned char _BYTE;

/* ------------------------------------------------------------------ */
/* sobj container taint-closure helpers                                */
/* ------------------------------------------------------------------ */

_DWORD *sobj_new(void);
int sobj_get_length(int a1);
const char *sobj_get_string(int a1);
int sobj_add_string(_DWORD *a1, const char *a2);
void sobj_del(_DWORD *ptr);
int sub_416D64(int a1);

/* ------------------------------------------------------------------ */
/* link-only entry helpers (outside the reconstructed path)           */
/* ------------------------------------------------------------------ */

extern char *optarg;

/* Globals referenced by fwupdater_main. Declared here so the translation
 * unit links on its own; storage shape preserved as 4-byte int, matching the
 * MIPS o32 original. */
int dword_437F10 = 0;
int dword_437F14 = 0;

/* Link-only callees of fwupdater_main. They are outside the sub_408170 ->
 * fopen source-to-sink path, so minimal linkable bodies are acceptable. */
void sub_40872C(int a1)
{
  (void)a1;
}

int seama_file_check(char *a1)
{
  (void)a1;
  return 0;
}

void fwupgrade_log(int a1)
{
  (void)a1;
}

void sub_4086E8(int a1)
{
  (void)a1;
}

/* ------------------------------------------------------------------ */
/* 0x408170 : entry function (must_preserve)                           */
/* ------------------------------------------------------------------ */

int sub_408170(char *a1)
{
  void *v1; // $s4
  int v2; // $s0
  FILE *v3; // $s1
  int v4; // $s5
  int v5; // $s7
  const char *string; // $s3
  const char *v7; // $a0
  size_t v8; // $s6
  unsigned int v9; // $s0
  int v10; // $v0
  size_t v11; // $s6
  char *v12; // $v1
  int v13; // $v0
  size_t v14; // $v1
  int v15; // $v0
  size_t v16; // $v1
  FILE *v17; // $s6
  size_t v18; // $v0
  int v19; // $v0
  size_t v20; // $a0
  int result; // $v0
  int v22; // [sp+18h] [-450h] BYREF
  int v23; // [sp+1Ch] [-44Ch]
  int v24; // [sp+20h] [-448h] BYREF
  int v25; // [sp+24h] [-444h]
  char v26; // [sp+28h] [-440h] BYREF
  unsigned short v27; // [sp+2Eh] [-43Ah]
  unsigned int v28; // [sp+30h] [-438h]
  char v29; // [sp+34h] [-434h] BYREF
  _BYTE v30[1028]; // [sp+44h] [-424h] BYREF
  char *s; // [sp+448h] [-20h]
  size_t v32; // [sp+44Ch] [-1Ch]
  fpos_t *pos; // [sp+450h] [-18h]
  void *ptr; // [sp+454h] [-14h]
  struct timeval *tv; // [sp+458h] [-10h]
  struct timeval *v36; // [sp+45Ch] [-Ch]
  char *filename; // [sp+460h] [-8h]

  filename = a1;
  v1 = (void *)sobj_new();
  if ( !v1 )
  {
    v2 = 1;
    printf("%s: sobj_new() error!\n", "fwupdate");
    return v2;
  }
  v3 = sink_hook_fopen(filename, "r+");
  if ( v3 )
  {
    pos = (fpos_t *)&v29;
    v4 = 0;
    v5 = 0;
    string = 0;
    ptr = &v26;
    tv = (struct timeval *)&v22;
    v36 = (struct timeval *)&v24;
    while ( !feof(v3) )
    {
      v2 = 0;
      if ( ferror(v3) )
        goto LABEL_61;
      fgetpos(v3, pos);
      if ( fread(ptr, 0xCu, 1u, v3) != 1 )
      {
        v7 = "%s: unable to read SEAMA header!\n";
        goto LABEL_16;
      }
      v8 = v27;
      if ( v27 >= 0x401u )
      {
        v7 = "%s: meta too large!\n";
        goto LABEL_16;
      }
      v9 = v28;
      if ( v28 && fread(v30, 1u, 0x10u, v3) != 16 )
      {
        v7 = "%s: checksum err!\n";
        goto LABEL_16;
      }
      v10 = 28;
      if ( v8 )
      {
        v32 = fread(v30, 1u, v8, v3);
        if ( v32 != v8 )
        {
          v7 = "%s: SEAMA meta error!\n";
          goto LABEL_16;
        }
        string = 0;
        v4 = v5;
        if ( sobj_get_length((int)v1) )
        {
          string = (const char *)sobj_get_string((int)v1);
          v4 = v5;
        }
        v11 = 0;
        v12 = (char *)v30;
        do
        {
          s = v12;
          v13 = strncasecmp("dev=", v12, 4u);
          v14 = v11 + 4;
          if ( v13 )
          {
            if ( !strcasecmp("noheader=1", s) )
            {
              if ( v9 )
                ++v4;
              else
                ++v5;
            }
          }
          else if ( v9 )
          {
            string = (const char *)&v30[v14];
          }
          else
          {
            sobj_add_string((_DWORD *)v1, (const char *)&v30[v14]);
          }
          v11 += strlen(s) + 1;
          v12 = (char *)&v30[v11];
        }
        while ( v11 < v32 );
        v10 = v32 + 28;
      }
      if ( v9 )
      {
        if ( !string )
        {
          while ( !feof(v3) )
          {
            v15 = ferror(v3);
            v16 = 1024;
            if ( v9 < 0x401 )
              v16 = v9;
            if ( v15 )
            {
              v2 = 0;
              goto LABEL_61;
            }
            v9 -= fread(v30, 1u, v16, v3);
            if ( !v9 )
            {
              v2 = 0;
              goto LABEL_61;
            }
          }
          break;
        }
        if ( !v4 )
        {
          v9 += v10;
          fsetpos(v3, pos);
        }
        printf("FWUPDATER: about to write %ld bytes data to %s\n", v9, string);
        gettimeofday(tv, 0);
        v17 = sink_hook_fopen(string, "w+");
        while ( v9 && !feof(v3) )
        {
          v19 = ferror(v3);
          v20 = 1024;
          if ( v9 < 0x401 )
            v20 = v9;
          if ( v19 )
            break;
          v18 = fread(v30, 1u, v20, v3);
          v9 -= v18;
          if ( v17 )
            fwrite(v30, 1u, v18, v17);
        }
        if ( v17 )
          fclose(v17);
        gettimeofday(v36, 0);
        if ( v25 < v23 )
        {
          v25 += 1000000;
          --v24;
        }
        printf("FWUPDATER: cost %d.%06d seconds\n", v24 - v22, v25 - v23);
      }
    }
    v2 = 0;
  }
  else
  {
    v7 = "%s: fopen err!\n";
LABEL_16:
    v2 = 1;
    printf(v7, "fwupdate");
  }
LABEL_61:
  sobj_del((_DWORD *)v1);
  result = v2;
  if ( v3 )
  {
    fclose(v3);
    return v2;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x416774 : sobj_get_string (taint closure)                          */
/* ------------------------------------------------------------------ */
const char *sobj_get_string(int a1)
{
  const char *result; // $v0

  result = 0;
  if ( a1 )
  {
    result = *(const char **)(a1 + 20);
    if ( !result )
      return "";
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x4167E8 : sobj_get_length (taint closure)                          */
/* ------------------------------------------------------------------ */
int sobj_get_length(int a1)
{
  int result; // $v0

  result = 0;
  if ( a1 )
    return *(_DWORD *)(a1 + 16);
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x416DE8 : sobj_add_string (taint closure)                          */
/* ------------------------------------------------------------------ */
int sobj_add_string(_DWORD *a1, const char *a2)
{
  size_t v3; // $v0
  const char *v4; // $a1
  unsigned int v5; // $s1
  int result; // $v0
  int v7; // $v0
  bool v8; // dc
  int v9; // $v0
  char *srca; // [sp+18h] [-Ch]

  if ( !a1 )
    return -1;
  if ( !a2 )
    return 0;
  v3 = strlen(a2);
  v4 = a2;
  v5 = v3;
  if ( !v3 )
    return 0;
  while ( 1 )
  {
    v9 = a1[4];
    if ( a1[3] - v9 >= v5 )
      break;
    srca = (char *)v4;
    v7 = sub_416D64((int)a1);
    v4 = srca;
    v8 = v7 < 0;
    result = -1;
    if ( v8 )
      return result;
  }
  strcpy((char *)(a1[5] + v9), v4);
  result = 0;
  a1[4] += v5;
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x416D64 : sub_416D64 (taint closure, sobj buffer grow)             */
/* ------------------------------------------------------------------ */
int sub_416D64(int a1)
{
  void *v2; // $a0
  int v3; // $a1
  int result; // $v0

  if ( !a1 )
    return -1;
  v2 = *(void **)(a1 + 20);
  if ( v2 )
  {
    v3 = *(_DWORD *)(a1 + 12);
    *(_DWORD *)(a1 + 12) = v3 + 32;
    *(_DWORD *)(a1 + 20) = (unsigned int)(size_t)realloc(v2, v3 + 33);
  }
  else
  {
    *(_DWORD *)(a1 + 12) = 32;
    *(_DWORD *)(a1 + 20) = (unsigned int)(size_t)malloc(0x21u);
  }
  result = 0;
  if ( !*(_DWORD *)(a1 + 20) )
    return -1;
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x417BAC : sobj_new (taint closure)                                 */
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
    result[1] = (unsigned int)(size_t)result;
    *result = (unsigned int)(size_t)result;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x416C40 : sobj_del (taint closure, cleanup)                        */
/* ------------------------------------------------------------------ */
void sobj_del(_DWORD *ptr)
{
  void *v2; // $a0

  if ( ptr )
  {
    v2 = (void *)(size_t)ptr[5];
    if ( v2 )
      free(v2);
    free(ptr);
  }
}

/* ------------------------------------------------------------------ */
/* 0x408770 : fwupdater_main (link-only; body preserved)               */
/* ------------------------------------------------------------------ */
void fwupdater_main(int a1, char *const *a2)
{
  int v3; // $a0
  int v4; // $v0
  int v5; // $s0
  int v6; // $a0

  while ( 1 )
  {
    v4 = getopt(a1, a2, "hi:v:");
    if ( v4 <= 0 )
      break;
    if ( v4 == 105 )
    {
      dword_437F14 = (int)(size_t)optarg;
    }
    else
    {
      v3 = -1;
      if ( v4 != 118 )
      {
        if ( v4 == 104 )
          v3 = 0;
        sub_40872C(v3);
      }
      dword_437F10 = 1;
      dword_437F14 = (int)(size_t)optarg;
    }
  }
  if ( !dword_437F14 )
    sub_40872C(-1);
  if ( dword_437F10 == 1 )
  {
    v5 = seama_file_check((char *)(size_t)dword_437F14);
  }
  else
  {
    v5 = sub_408170((char *)(size_t)dword_437F14);
    fwupgrade_log(v5);
  }
  v6 = v5;
  if ( dword_437F10 != 1 )
    v6 = 0;
  sub_4086E8(v6);
}
