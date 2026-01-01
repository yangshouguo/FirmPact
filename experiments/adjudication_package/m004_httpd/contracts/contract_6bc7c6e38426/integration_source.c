/*
 * Reconstructed source-to-sink path.
 *
 * entry:  sub_411700 (0x411700)
 * sink:   system     (0x425018, external libc import)
 *
 * Recovered from IDA decompile (411700.c) and disassembly (411700.asm).
 * The entry is a variadic command builder: it formats its arguments into a
 * 1028-byte stack buffer (max 0x400 = 1024 bytes written) with vsnprintf and
 * hands the resulting string directly to system(). The format string and the
 * variadic arguments are the source inputs that propagate to the sink.
 *
 * system() is an external imported libc routine (exported only as
 * ".extern system" in 425018.asm); it is declared through <stdlib.h> and is
 * not redefined here. The sink call and its argument (the formatted buffer
 * `s`) are preserved exactly.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m004_httpd/contracts/contract_6bc7c6e38426/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_411700(char *format, ...)
{
  char s[1028];       /* [sp+1Ch] [-404h] BYREF */
  va_list arg;        /* [sp+42Ch] [+Ch]   BYREF */

  va_start(arg, format);
  vsnprintf(s, 0x400u, format, arg);
  va_end(arg);

  return sink_hook_system(s);
}
