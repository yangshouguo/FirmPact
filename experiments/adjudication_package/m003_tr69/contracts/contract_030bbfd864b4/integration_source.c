/*
 * Reconstruction for contract_030bbfd864b4
 *
 *   entry : sub_4A4908 @ 0x4a4908
 *   sink  : sprintf   @ 0x58c3b4 (libc extern, resolved via <stdio.h>)
 *
 * Source-to-sink path:
 *   sub_4A5350 -> sub_4A4908(a1) -> sprintf((char *)v6, "%s:", a1)
 *
 * `a1` is a caller-controlled interface name (ultimately derived from the
 * TR-069 / IGMP config in sub_4A5350) and flows verbatim into the `%s`
 * conversion of sprintf writing to the 32-byte stack buffer v6.  The value
 * is also used as the strstr() needle for scanning /proc/net/dev output.
 * The datapath is preserved exactly as decompiled.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_030bbfd864b4/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef __fastcall
#define __fastcall
#endif

typedef unsigned int _DWORD;

/* ---- external (off-path) helpers referenced by the caller ------------- */

extern int tcapi_get(const char *key, const char *field, void *out);
extern int getTheValue(char **a1, _DWORD *a2, int a3, const char *value);

/* ---- forward declarations of on-path functions ------------------------ */

int __fastcall sub_4A4908(const char *a1);
int __fastcall sub_4A5350(char **a1, _DWORD *a2, int a3);

/* ----------------------------------------------------------------------- */
/* entry: 0x4a4908                                                          */
/* ----------------------------------------------------------------------- */
int __fastcall sub_4A4908(const char *a1)
{
  size_t v1; // $v0
  FILE *stream; // [sp+38h] [+38h]
  char *s; // [sp+3Ch] [+3Ch]
  char v5[1024]; // [sp+40h] [+40h] BYREF
  _DWORD v6[8]; // [sp+440h] [+440h] BYREF
  _DWORD v7[4]; // [sp+460h] [+460h] BYREF
  char v8; // [sp+470h] [+470h] BYREF
  char v9; // [sp+870h] [+870h] BYREF
  char v10; // [sp+C70h] [+C70h] BYREF
  char v11; // [sp+1070h] [+1070h] BYREF
  char v12; // [sp+1470h] [+1470h] BYREF
  char v13; // [sp+1870h] [+1870h] BYREF
  char v14; // [sp+1C70h] [+1C70h] BYREF
  char v15; // [sp+2070h] [+2070h] BYREF

  memset(v5, 0, sizeof(v5));
  memset(v6, 0, sizeof(v6));
  memset(v7, 0, sizeof(v7));
  sink_hook_system("cat /proc/net/dev > /var/tmp/igmpMultiPkg");
  stream = fopen("/var/tmp/igmpMultiPkg", "r");
  if ( stream )
  {
    sprintf((char *)v6, "%s:", a1);
    while ( fgets(v5, 1024, stream) )
    {
      s = strstr(v5, (const char *)v6);
      if ( s )
      {
        v1 = strlen((const char *)v6);
        sscanf(&s[v1], "%s %s %s %s %s %s %s %s %s", &v8, &v9, &v10, &v11, &v12, &v13, &v14, (char *)v7, &v15);
        break;
      }
    }
    fclose(stream);
    unlink("/var/tmp/igmpMultiPkg");
    if ( atoi((const char *)v7) >= 0 )
      return atoi((const char *)v7);
    else
      return -1;
  }
  else
  {
    unlink("/var/tmp/igmpMultiPkg");
    return -1;
  }
}

/* ----------------------------------------------------------------------- */
/* caller: 0x4a5350  (must_define_functions, reproduced faithfully)         */
/* ----------------------------------------------------------------------- */
int __fastcall sub_4A5350(char **a1, _DWORD *a2, int a3)
{
  int v4; // [sp+18h] [+18h]
  int v5; // [sp+1Ch] [+1Ch]
  _DWORD v6[4]; // [sp+20h] [+20h] BYREF
  _DWORD v7[8]; // [sp+30h] [+30h] BYREF
  _DWORD v8[8]; // [sp+50h] [+50h] BYREF

  memset(v6, 0, sizeof(v6));
  memset(v7, 0, sizeof(v7));
  memset(v8, 0, sizeof(v8));
  v5 = atoi(*(const char **)(long)(a3 + 56)) - 1;
  sprintf((char *)v7, "port%d", v5);
  tcapi_get("Info_Igmp", (const char *)v7, v6);
  sprintf((char *)v7, "interface%s", (const char *)v6);
  tcapi_get("Info_Igmp", (const char *)v7, v8);
  v4 = sub_4A4908((const char *)v8);
  if ( v4 > 0 )
    sprintf((char *)v7, "%d", v4);
  else
    strcpy((char *)v7, "0");
  return getTheValue(a1, a2, a3, (const char *)v7);
}


/* firmfuzz: reconstructed bodies backfilled from cache for: getTheValue */
int getTheValue(char **a1, _DWORD *a2, int a3, const char *a4)
{
  (void)a1;
  (void)a2;
  (void)a3;
  (void)a4;
  return 0;
}

/* firmfuzz: reconstructed bodies backfilled from cache for: tcapi_get */
int tcapi_get(const char *key, const char *field, void *out)
{
  (void)key;
  (void)field;
  (void)out;
  return 0;
}
