/*
 * LLVMFuzzerTestOneInput harness for reconstructed entry sub_415FD0.
 *
 * Entry signature (reconstructed):
 *   int sub_415FD0(char *s, int a2, const char *a3, ...);
 *
 * The entry formats its variadic arguments into a stack command buffer via
 * vsnprintf() and feeds the resulting command string to popen(., "r"), then
 * reads up to (a2 - 1) bytes of child output into the caller buffer `s`.
 * Effective sink: popen -> command_injection.
 *
 * Fuzz framing ("bytes" style):
 *   - The fuzzer-controlled bytes are the format string (a3), the argument
 *     that flows directly into the command buffer and reaches the execution
 *     sink. This lets shell metacharacters / command separators in the input
 *     be preserved into the sink argument.
 *   - `s` is a fixed, caller-owned output buffer; `a2` is its real size so
 *     the entry can never write past it.
 *   - No environment variables, filesystem fixtures, or argv/stdin channels
 *     are modeled for this target (filesystem sandbox disabled, no env keys).
 *
 * The runner deterministically rewrites the reconstructed `popen` call site to
 * the shared sink hook (sink_hook_popen), which records the command argument
 * and blocks host command execution.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_5f5dca24f5e9/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_415FD0(char *s, int a2, const char *a3, ...);

#define FIRMFUZZ_OUT_BUF_SZ 1024
#define FIRMFUZZ_FMT_BUF_SZ 1024

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char outbuf[FIRMFUZZ_OUT_BUF_SZ];
  char fmt[FIRMFUZZ_FMT_BUF_SZ];
  size_t fmt_len;

  /* Bound the format string to a NUL-terminated, fixed-size buffer. The
   * format limit matches the entry's own 0x400 command buffer so the
   * formatted command always fits in the reconstructed stack buffer. */
  if (Size > (sizeof(fmt) - 1))
    fmt_len = sizeof(fmt) - 1;
  else
    fmt_len = Size;

  if (fmt_len != 0)
    memcpy(fmt, Data, fmt_len);
  fmt[fmt_len] = '\0';

  /* Feed the fuzzer-controlled format string to the command formatter; the
   * resulting command reaches the popen sink (rewritten to sink hook). */
  sub_415FD0(outbuf, (int)sizeof(outbuf), fmt);

  return 0;
}
