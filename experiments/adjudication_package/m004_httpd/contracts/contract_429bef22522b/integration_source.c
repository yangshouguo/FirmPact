/*
 * Reconstruction of sub_411774 (0x411774)
 * Source-to-sink path: sub_411774 -> popen (execution sink, command_injection)
 *
 * The entry function is reconstructed directly from its IDA decompile:
 * control flow, the variadic format expansion into the command buffer, the
 * read-back loop, cleanup ordering, and the exact sink-argument construction
 * (popen(sa, "r")) are preserved.
 *
 * Sink: popen @ 0x424ea8.  The IDA export records this address as
 * ".extern popen" (export-type: disassembly-fallback, callees: none), i.e. it
 * is a libc import rather than firmware-resident code, so there is no
 * decompile to reconstruct a body from.  It is therefore resolved through the
 * standard headers, which keeps popen an ordinary interposable library call so
 * the execution sink remains reachable and its argument observable.
 */

#include <stdio.h>
#include <string.h>
#include <stdarg.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m004_httpd/contracts/contract_429bef22522b/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_411774(char *s, int a2, const char *a3, ...)
{
  FILE *v5; // $s1
  int v6; // $s3
  int i; // $s0
  int v8; // $v0
  char *v9; // $a0
  int v10; // $a1
  char sa[1028]; // [sp+1Ch] [-404h] BYREF
  va_list arg; // [sp+444h] [+24h] BYREF

  va_start(arg, a3);
  vsnprintf(sa, 0x400u, a3, arg);
  v5 = sink_hook_popen(sa, "r");
  if ( v5 )
  {
    v6 = a2 - 1;
    for ( i = 0; i < v6; ++i )
    {
      v8 = fgetc(v5);
      if ( v8 == -1 )
        break;
      s[i] = v8;
    }
    s[i] = 0;
    pclose(v5);
    v9 = &s[strlen(s) - 1];
    v10 = 0;
    if ( *v9 == 10 )
      *v9 = 0;
  }
  else
  {
    *s = 0;
    return -1;
  }
  return v10;
}
