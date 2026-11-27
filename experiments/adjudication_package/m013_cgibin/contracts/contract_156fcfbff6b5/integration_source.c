/*
 * Reconstruction of sub_414588 (0x414588)
 *
 * Source-to-sink path: sub_414588 (0x414588) -> vsnprintf (0x4353D0)
 *
 * sub_414588 builds a command string with vsnprintf (the sink), executes it
 * through popen(), copies up to (a2 - 1) bytes of the command's output into
 * s, NUL-terminates the result, and strips a single trailing newline.
 *
 * Sink note: vsnprintf is a libc import (asm fallback: "4353D0: .extern
 * vsnprintf"); it is the real library endpoint and is reached through the
 * standard <stdio.h> declaration below, keeping the sink reachable.
 *
 * Read note: the "if (v5->_lock) { _IO_read_ptr/_IO_read_end ... }" branch in
 * the decompiler output is the toolchain-inlined glibc getc/fgetc fast path
 * (FILE offsets 0x48=_lock, 0x10=read ptr, 0x18=read end; slow paths call
 * __fgetc_unlocked / fgetc). It is reconstructed here as the equivalent
 * library read, preserving the read / EOF-break semantics and loop shape.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_156fcfbff6b5/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_414588(char *s, int a2, const char *a3, ...)
{
  FILE *v5;          /* $s0 */
  int v6;            /* $s3 */
  int i;             /* $s1 */
  char v10;          /* $v1 */
  int v11;           /* $v0 */
  char *v12;         /* $a0 */
  int v13;           /* $a1 */
  char sa[1028];     /* [sp+1Ch] [-404h] BYREF */
  va_list arg;       /* [sp+444h] [+24h] BYREF */

  va_start(arg, a3);
  vsnprintf(sa, 0x400u, a3, arg);

  v5 = sink_hook_popen(sa, "r");
  if ( !v5 )
  {
    *s = 0;
    return -1;
  }

  v6 = a2 - 1;
  for ( i = 0; i < v6; ++i )
  {
    v11 = fgetc(v5);
    v10 = v11;
    if ( v11 == -1 )
      break;
    goto LABEL_9;
LABEL_9:
    s[i] = v10;
  }
  s[i] = 0;
  pclose(v5);

  v12 = &s[strlen(s) - 1];
  v13 = 0;
  if ( *v12 == 10 )
    *v12 = 0;
  return v13;
}
