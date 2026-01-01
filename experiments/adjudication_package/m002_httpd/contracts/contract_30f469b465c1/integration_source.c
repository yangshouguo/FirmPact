/*
 * Reconstruction of source-to-sink entry function sub_41BC70 (0x41bc70).
 *
 * Contract: contract_30f469b465c1
 *   entry : sub_41BC70 (0x41bc70)   [must_preserve]
 *   sink  : vsnprintf (0x436ccc)    [must_preserve]  -> imported libc symbol
 *           system    (0x436e28)    [must_preserve]  -> imported libc symbol
 *
 * Behavior preserved from decompile:
 *   - varargs entry (format, ...) with a 1028-byte stack buffer `s`
 *   - va_start on the variadic argument list
 *   - vsnprintf(s, 0x400, format, arg)  -- bounded formatting into `s`
 *   - system(s) executes the formatted string (templated command sink)
 *   - return value of system() is the function result
 *
 * vsnprintf (0x436ccc) and system (0x436e28) are external imports (PLT
 * `.extern` entries); their call sites, argument order and argument
 * construction are preserved verbatim. They remain resolved through the
 * platform C library (stdio.h / stdlib.h) so the sink stays reachable and
 * no library semantics are invented or shadowed.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_30f469b465c1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41BC70(char *format, ...)
{
  char s[1028];      /* [sp+1Ch] BYREF */
  va_list arg;       /* [sp+42Ch] BYREF */

  va_start(arg, format);
  vsnprintf(s, 0x400u, format, arg);
  return sink_hook_system(s);
}
