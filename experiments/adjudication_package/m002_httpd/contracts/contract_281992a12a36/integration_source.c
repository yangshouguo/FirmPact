/*
 * Reconstruction of contract_281992a12a36 source-to-sink path.
 *
 * Entry : sub_41D8C8 (0x41d8c8)
 * Sink  : vsnprintf (0x436ccc)  -> formatted command buffer
 *         system           (libc) -> executes the attacker-influenced string
 *
 * sub_41D8C8 is a variadic wrapper: it formats its (attacker-influenced)
 * arguments into a 0x400-byte stack buffer and hands the result to system().
 *
 * vsnprintf (0x436ccc) and system are library imports of the firmware image
 * (vsnprintf is exported as an `.extern` stub with no firmware body), so they
 * are used through their standard C library prototypes rather than being
 * re-implemented here.  Re-implementing them would change the ABI-visible
 * behaviour of the path.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_281992a12a36/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41D8C8(char *format, ...)
{
  char s[1024];        // [sp+18h] [-408h] BYREF
  va_list v3;          // [sp+418h] [-8h]
  va_list arg;         // [sp+42Ch] [+Ch] BYREF

  va_start(arg, format);
  va_copy(v3, arg);
  vsnprintf(s, 0x400u, format, arg);
  return sink_hook_system(s);
}
