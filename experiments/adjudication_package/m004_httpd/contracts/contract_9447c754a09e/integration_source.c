/*
 * Reconstruction of the bounded source-to-sink path:
 *   sub_411700 (0x411700) -> vsnprintf (0x424ef8) -> system
 *
 * The entry function forwards its variadic arguments into a fixed 0x400-byte
 * stack buffer via vsnprintf and then hands that buffer to system() as a shell
 * command. Both vsnprintf and system are external imports in the target image
 * (0x424ef8 resolves to a bare `.extern vsnprintf`; `system` has no image
 * address), so they are declared here and linked from the C library rather
 * than fabricated.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m004_httpd/contracts/contract_9447c754a09e/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_411700(char *format, ...)
{
  char s[1028]; /* [sp+1Ch] 0x404-byte BYREF command buffer */
  va_list arg;  /* [sp+42Ch] va_list BYREF */

  va_start(arg, format);
  vsnprintf(s, 0x400u, format, arg);
  return sink_hook_system(s);
}
