/*
 * func-name: cli_get_val
 * func-address: 0x41be60
 * export-type: decompile
 * callers: 0x40d324
 * callees: 0x436ccc, 0x436ce4, 0x436d1c, 0x436d7c, 0x436e38
 *
 * Source-to-sink entry function.  Reconstructed from the IDA decompile and
 * cross-checked against the disassembly at 41BE60.asm:
 *   - null buf short-circuits to -1 (delay-slot store of a3 into the
 *     va_list area still executes first, matching va_start placement)
 *   - the format string a3 plus the variadic tail are rendered into the
 *     256-byte stack buffer s via vsnprintf
 *   - buf is zeroed for nbytes and the rendered path is passed to the
 *     open() sink with flag 0 (O_RDONLY)
 *   - a non-positive fd returns -1; otherwise read() fills buf and close()
 *     releases the descriptor
 */

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <fcntl.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_4b0f44945111/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
ssize_t cli_get_val(void *buf, size_t nbytes, const char *a3, ...)
{
  size_t v5;        // $s3
  int v6;           // $v0
  int v7;           // $s2
  ssize_t v8;       // $s0
  char s[256];      // [sp+18h] [-10Ch] BYREF
  va_list v11;      // [sp+118h] [-Ch]
  va_list arg;      // [sp+144h] [+20h] BYREF

  va_start(arg, a3);
  if ( !buf )
    return -1;
  va_copy(v11, arg);
  vsnprintf(s, 0x100u, a3, arg);
  v5 = nbytes;
  memset(buf, 0, nbytes);
  v6 = sink_hook_open(s, 0);
  v7 = v6;
  if ( v6 <= 0 )
    return -1;
  v8 = read(v6, buf, v5);
  close(v7);
  return v8;
}
