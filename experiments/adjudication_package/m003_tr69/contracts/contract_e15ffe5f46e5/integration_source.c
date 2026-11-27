/*
 * Source-to-sink reconstruction.
 * Contract: contract_e15ffe5f46e5
 * Entry:    getWpsInfo @ 0x4ec4cc
 * Sink:     system     @ 0x58c4d0   (libc import; export-type disassembly-fallback,
 *                                    ".extern system" -> not defined in firmware,
 *                                    declared by <stdlib.h> as
 *                                    `int system(const char *command);`)
 *
 * Taint path: getWpsInfo() builds a shell command string with sprintf()
 * from caller-controlled a1/a2 and passes it to system() (sink). The
 * command-builder and its sink-argument construction are preserved verbatim.
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_e15ffe5f46e5/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int _DWORD;

/* Logging helper (reconstructed body below). */
int tcdbg_printf(const char *fmt, ...);

/* Sibling path helper reached from the link-only entry sub_4E9530. */
int getACWpsInfo(const char *a1, char *a2, int a3);

/* Path helper (reconstructed body below). */
int getTheValue(char **a1, _DWORD *a2, int a3, char *a4);

/* ---------------------------------------------------------------------------
 * Source-to-sink function 0x4ec4cc (must_preserve=true).
 * ------------------------------------------------------------------------- */
int getWpsInfo(const char *a1, const char *a2, char *a3, int a4)
{
  int result; // $v0
  size_t v5; // [sp+18h] [+18h]
  FILE *stream; // [sp+1Ch] [+1Ch]
  char *v7; // [sp+20h] [+20h]
  const char *v8; // [sp+24h] [+24h]
  char v9[128]; // [sp+28h] [+28h] BYREF
  char v10[128]; // [sp+A8h] [+A8h] BYREF

  result = (int)(uintptr_t)a1;
  if ( a1 )
  {
    result = (int)(uintptr_t)a2;
    if ( a2 )
    {
      result = (int)(uintptr_t)a3;
      if ( a3 )
      {
        v5 = strlen(a2);
        memset(v9, 0, sizeof(v9));
        memset(v10, 0, sizeof(v10));
        sprintf(v9, "/userfs/bin/iwpriv ra0 ar9_show %s > %s", a1, "/tmp/wpsInfo");
        sink_hook_system(v9);
        stream = fopen("/tmp/wpsInfo", "r");
        if ( stream )
        {
          while ( fgets(v10, 128, stream) )
          {
            v8 = strstr(v10, a2);
            if ( v8 )
            {
              v7 = strchr(v8, 10);
              if ( !v7 || a4 - 1 < v7 - &v8[v5] )
                break;
              strncpy(a3, &v8[v5], v7 - &v8[v5]);
              a3[v7 - &v8[v5]] = 0;
              memset(v10, 0, sizeof(v10));
            }
            else
            {
              memset(v10, 0, sizeof(v10));
            }
          }
          fclose(stream);
          return unlink("/tmp/wpsInfo");
        }
        else
        {
          tcdbg_printf("==> getRegistrarUUIDValue(): can not open file\n");
          return unlink("/tmp/wpsInfo");
        }
      }
    }
  }
  return result;
}

/* ---------------------------------------------------------------------------
 * Link-only entry 0x4e9530 (must_define_functions: linkable body).
 * Reconstructed from its decompile; drives the on-path getWpsInfo() call.
 * ------------------------------------------------------------------------- */
int sub_4E9530(char **a1, _DWORD *a2, int a3)
{
  char v4[36]; // [sp+1Ch] [+1Ch] BYREF

  memset(v4, 0, 0x21u);
  if ( atoi(*(const char **)(uintptr_t)(*(_DWORD *)(uintptr_t)(a3 + 56) + 56)) < 3 )
    getWpsInfo("get_wps_dyn_info", "DeviceName = ", v4, 33);
  else
    getACWpsInfo("device_name=", v4, 33);
  return getTheValue(a1, a2, a3, v4);
}


/* Off-path sibling (else branch of sub_4E9530); not on the source-to-sink
 * path for this contract. Linkable minimal body only. */
int getACWpsInfo(const char *a1, char *a2, int a3)
{
  (void)a1;
  (void)a2;
  (void)a3;
  return 0;
}

/* firmfuzz: reconstructed bodies backfilled from cache for: getTheValue, tcdbg_printf */
int getTheValue(char **a1, unsigned int *a2, int a3, char *a4)
{
  (void)a1;
  (void)a2;
  (void)a3;
  (void)a4;
  return 0;
}

int tcdbg_printf(const char *fmt, ...)
{
  int r;
  va_list ap;

  va_start(ap, fmt);
  r = vprintf(fmt, ap);
  va_end(ap);
  return r;
}
