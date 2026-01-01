/* LibFuzzer driver for sub_41D8C8 (command-injection path).
 *
 * sub_41D8C8 is a variadic wrapper that formats its (attacker-influenced)
 * arguments into a 0x400-byte stack buffer and passes the result to
 * system(). The driver feeds the fuzz input as the format string and
 * derives a bounded set of variadic arguments from the same input, so both
 * the format string and the substituted values are attacker-controlled.
 *
 * The execution sink (system) is intercepted/rewritten by the runner into a
 * sink hook; this driver never calls host command execution directly.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* Entry function reconstructed from firmware address 0x41d8c8. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_281992a12a36/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41D8C8(char *format, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  if (Size == 0) {
    return 0;
  }

  /* Format string: bounded, NUL-terminated copy of the whole input.
   * Shell metacharacters in this string flow through vsnprintf() into the
   * command buffer and reach the execution sink. */
  char fmt[1024];
  size_t fmt_n = (Size < sizeof(fmt) - 1) ? Size : (sizeof(fmt) - 1);
  memcpy(fmt, Data, fmt_n);
  fmt[fmt_n] = '\0';

  /* Deterministic variadic arguments so %s / %d / %x style specifiers in a
   * fuzzed format string consume well-formed values instead of garbage.
   * Extra arguments are harmless when the format references fewer of them. */
  char s1[128], s2[128], s3[128];
  size_t a1 = (Size / 4) % Size;
  size_t a2 = (Size / 2) % Size;
  size_t a3 = (Size - (Size / 4)) % Size;

  size_t n1 = (Size - a1) > 127 ? 127 : (Size - a1);
  memcpy(s1, Data + a1, n1);
  s1[n1] = '\0';

  size_t n2 = (Size - a2) > 127 ? 127 : (Size - a2);
  memcpy(s2, Data + a2, n2);
  s2[n2] = '\0';

  size_t n3 = (Size - a3) > 127 ? 127 : (Size - a3);
  memcpy(s3, Data + a3, n3);
  s3[n3] = '\0';

  int i1 = 0, i2 = 0, i3 = 0;
  if (Size >= 4)  memcpy(&i1, Data, 4);
  if (Size >= 8)  memcpy(&i2, Data + 4, 4);
  if (Size >= 12) memcpy(&i3, Data + 8, 4);

  /* Pass attacker-influenced format string and variadic arguments. */
  sub_41D8C8(fmt, s1, i1, s2, i2, s3, i3);

  return 0;
}
