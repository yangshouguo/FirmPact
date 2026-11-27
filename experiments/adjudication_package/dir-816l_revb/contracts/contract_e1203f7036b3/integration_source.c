/*
 * Reconstructed source-to-sink path for contract_e1203f7036b3.
 * entry_function : sub_4080F0   (0x4080F0)
 * sink_function  : fopen        (0x43ADCC, external libc symbol)
 *
 * The bodies below are faithful reconstructions of the supplied IDA
 * decompilations.  Control flow, source propagation, cleanup labels
 * (LABEL_16 / LABEL_61), the sink-argument construction and the
 * sobj container data flow are preserved verbatim.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <sys/time.h>

/* IDA pseudo-types used by the decompiler output. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_e1203f7036b3/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int   _DWORD;
typedef unsigned char  _BYTE;

/* ------------------------------------------------------------------ */
/* Sink: fopen(0x43ADCC).                                              */
/*                                                                     */
/* The export for this address is `export-type: disassembly-fallback`  */
/* with the single statement `.extern fopen` and `fallback-reason:     */
/* decompile returned None`.  It is a genuine external library symbol  */
/* referenced through the import/PLT mechanism, therefore it is        */
/* declared (never re-implemented) exactly as the firmware does.       */
/* ------------------------------------------------------------------ */
extern FILE *sink_hook_fopen(const char *path, const char *mode);

/* Path entry, defined below. */
int sub_4080F0(char *a1);

/* ------------------------------------------------------------------ */
/* fwupdater_main (0x4086F0) - link-only definition                    */
/* (must_define_functions: linkable_body_minimal_stub_ok).             */
/* ------------------------------------------------------------------ */
void fwupdater_main(int a1, char *const *a2)
{
  (void)a1;
  (void)a2;
  /* Link-only placeholder.  This routine is the CLI entry that calls
   * sub_4080F0; its option parsing is outside the contracted
   * source-to-sink path, so a minimal linkable body is provided. */
  (void)&sub_4080F0;
}

/* ------------------------------------------------------------------ */
/* sobj container helpers (taint closure, 0x4160D4..0x41750C)          */
/* ------------------------------------------------------------------ */

/* sobj_new @ 0x41750C */
_DWORD *sobj_new(void)
{
  _DWORD *result; // $v0

  result = (_DWORD *)malloc(0x18u);
  if ( result )
  {
    result[2] = 0;
    result[3] = 0;
    result[4] = 0;
    result[5] = 0;
    result[1] = (_DWORD)result;
    *result = (_DWORD)result;
  }
  return result;
}

/* sobj_del @ 0x4165A0 */
void sobj_del(_DWORD *ptr)
{
  void *v2; // $a0

  if ( ptr )
  {
    v2 = (void *)ptr[5];
    if ( v2 )
      free(v2);
    free(ptr);
  }
}

/* sobj_get_length @ 0x416148 */
int sobj_get_length(int a1)
{
  int result; // $v0

  result = 0;
  if ( a1 )
    return *(_DWORD *)(a1 + 16);
  return result;
}

/* sobj_get_string @ 0x4160D4 */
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

/* sub_4166C4 @ 0x4166C4 - grow the sobj string buffer */
int sub_4166C4(int a1)
{
  void *v2; // $a0
  int v3;   // $a1
  int result; // $v0

  if ( !a1 )
    return -1;
  v2 = *(void **)(a1 + 20);
  if ( v2 )
  {
    v3 = *(_DWORD *)(a1 + 12);
    *(_DWORD *)(a1 + 12) = v3 + 32;
    *(_DWORD *)(a1 + 20) = (int)realloc(v2, v3 + 33);
  }
  else
  {
    *(_DWORD *)(a1 + 12) = 32;
    *(_DWORD *)(a1 + 20) = (int)malloc(0x21u);
  }
  result = 0;
  if ( !*(_DWORD *)(a1 + 20) )
    return -1;
  return result;
}

/* sobj_add_string @ 0x416748 */
int sobj_add_string(_DWORD *a1, const char *a2)
{
  size_t v3;       // $v0
  const char *v4;  // $a1
  unsigned int v5; // $s1
  int result;      // $v0
  int v7;          // $v0
  bool v8;         // dc
  int v9;          // $v0
  char *srca;      // [sp+18h] [-Ch]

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
    v7 = sub_4166C4((int)a1);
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
/* sub_4080F0 @ 0x4080F0 - path entry                                  */
/* ------------------------------------------------------------------ */
int sub_4080F0(char *a1)
{
  void *v1;                // $s4
  int v2;                  // $s0
  FILE *v3;                // $s1
  int v4;                  // $s5
  int v5;                  // $s7
  const char *string;      // $s3
  const char *v7;          // $a0
  size_t v8;               // $s6
  unsigned int v9;         // $s0
  int v10;                 // $v0
  size_t v11;              // $s6
  char *v12;               // $v1
  int v13;                 // $v0
  size_t v14;              // $v1
  int v15;                 // $v0
  size_t v16;              // $v1
  FILE *v17;               // $s6
  size_t v18;              // $v0
  int v19;                 // $v0
  size_t v20;              // $a0
  int result;              // $v0
  int v22;                 // [sp+18h] [-450h] BYREF
  int v23;                 // [sp+1Ch] [-44Ch]
  int v24;                 // [sp+20h] [-448h] BYREF
  int v25;                 // [sp+24h] [-444h]
  char v26;                // [sp+28h] [-440h] BYREF
  unsigned short v27;      // [sp+2Eh] [-43Ah]
  unsigned int v28;        // [sp+30h] [-438h]
  char v29;                // [sp+34h] [-434h] BYREF
  _BYTE v30[1028];         // [sp+44h] [-424h] BYREF
  char *s;                 // [sp+448h] [-20h]
  size_t v32;              // [sp+44Ch] [-1Ch]
  fpos_t *pos;             // [sp+450h] [-18h]
  void *ptr;               // [sp+454h] [-14h]
  struct timeval *tv;      // [sp+458h] [-10h]
  struct timeval *v36;     // [sp+45Ch] [-Ch]
  char *filename;          // [sp+460h] [-8h]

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
        v12 = v30;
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
            string = &v30[v14];
          }
          else
          {
            sobj_add_string((_DWORD *)v1, &v30[v14]);
          }
          v11 += strlen(s) + 1;
          v12 = &v30[v11];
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
