/*
 * libFuzzer driver for decompiled entry: sub_414588 (0x414588)
 *
 * Entry prototype (reconstructed):
 *   int sub_414588(char *s, int a2, const char *a3, ...);
 *
 * The function builds a command string via vsnprintf(sa, 0x400, a3, arg),
 * executes it through popen(sa, "r"), copies up to (a2 - 1) bytes of the
 * command output into s, NUL-terminates s, and strips one trailing newline.
 *
 * Sink: popen (command_injection). The runner deterministically rewrites the
 * popen callsite in the reconstructed core source to the shared sink hook
 * runtime (sink_hook_popen), which records the command argument and blocks
 * host execution. This driver only supplies attacker-controlled bytes to the
 * entry and must not execute host commands itself.
 *
 * Entry binding (runtime_api_contract): style "bytes". The fuzz input is the
 * attacker-controlled format string that flows into vsnprintf -> popen; a
 * dedicated stack output buffer (not the const fuzz buffer) is used for s, and
 * bounded fuzz bytes are also supplied as varargs so %s/%d/%x conversions that
 * the firmware might use to compose the command carry fuzz-influenced data.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_156fcfbff6b5/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_414588(char *s, int a2, const char *a3, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char out[1024];
  char fmt[512];
  size_t fmt_len;

  if (Size == 0)
    return 0;

  /* Bounded copy of the fuzz bytes into a NUL-terminated format string. */
  fmt_len = Size < (sizeof(fmt) - 1) ? Size : (sizeof(fmt) - 1);
  memcpy(fmt, Data, fmt_len);
  fmt[fmt_len] = '\0';

  /*
   * s        -> dedicated stack output buffer (never the const fuzz input).
   * a2       -> output capacity.
   * a3       -> attacker-controlled format string.
   * varargs  -> bounded fuzz-influenced values for common printf conversions.
   */
  sub_414588(out, (int)sizeof(out), fmt,
             (const char *)Data, (int)Size, (unsigned int)Size);

  return 0;
}
