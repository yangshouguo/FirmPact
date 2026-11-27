/*
 * Source-to-sink reconstruction.
 *   entry : getACWpsInfo  (0x4ec820)
 *   sink  : sprintf       (0x58c3b4, external libc symbol -- `.extern sprintf`)
 *   path  : command-builder sink; formats a shell pipeline that embeds the
 *           caller-supplied selector `a1` verbatim as a grep pattern.
 *
 * Reconstructed from the IDA decompile and cross-checked against the MIPS32
 * disassembly (MIPS o32 ABI, $a0/$a1/$a2 argument registers, GP-relative
 * literals).  Control flow, branch order, fallthrough, loop structure,
 * cleanup (fclose/unlink), source propagation and the variadic sink argument
 * list are preserved exactly.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Firmware debug logger (variadic, callee 0x58c4d0 of getACWpsInfo).
 * Reconstructed as a printf wrapper so the caller links; it only logs a
 * diagnostic and does not touch the source-to-sink dataflow. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_514618f7be49/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int tcdbg_printf(const char *fmt, ...)
{
  int r;
  va_list ap;

  va_start(ap, fmt);
  r = vprintf(fmt, ap);
  va_end(ap);
  return r;
}

int getACWpsInfo(const char *a1, char *a2, int a3)
{
  int result = 0;     /* $v0 -- returned only when a1 or a2 is NULL */
  size_t v4;          /* [sp+18h] */
  FILE *stream;       /* [sp+1Ch] */
  char *v6;           /* [sp+20h] */
  const char *v7;     /* [sp+24h] */
  char v8[128];       /* [sp+28h] */
  char v9[128];       /* [sp+A8h] */

  if ( a1 )
  {
    if ( a2 )
    {
      v4 = strlen(a1);
      memset(v8, 0, sizeof(v8));
      memset(v9, 0, sizeof(v9));
      /* SINK: source `a1` flows directly into the command string.
       * 4-argument surface: a0=v8, a1=format, a2=a1, a3="/tmp/wpsInfo". */
      sprintf(v8, "cat /var/secath0 | grep %s > %s", a1, "/tmp/wpsInfo");
      sink_hook_system(v8);
      stream = fopen("/tmp/wpsInfo", "r");
      if ( stream )
      {
        while ( fgets(v9, 128, stream) )
        {
          v7 = strstr(v9, a1);
          if ( v7 )
          {
            v6 = strchr(v7, 10);
            if ( !v6 || a3 - 1 < v6 - &v7[v4] )
              break;
            strncpy(a2, &v7[v4], v6 - &v7[v4]);
            a2[v6 - &v7[v4]] = 0;
            memset(v9, 0, sizeof(v9));
          }
          else
          {
            memset(v9, 0, sizeof(v9));
          }
        }
        fclose(stream);
        return unlink("/tmp/wpsInfo");
      }
      else
      {
        tcdbg_printf("==> getACWpsInfo(): can not open file\n");
        return unlink("/tmp/wpsInfo");
      }
    }
  }
  return result;
}
