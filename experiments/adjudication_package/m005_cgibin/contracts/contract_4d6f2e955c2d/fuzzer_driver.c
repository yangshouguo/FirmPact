/*
 * libFuzzer driver for decompiled entry sub_415EA0 (0x415EA0).
 *
 * Reconstructed signature:
 *   int sub_415EA0(char *s, int a2, const char *a3, ...);
 *
 * Source -> sink data flow (reconstructed verbatim):
 *   The variadic format string a3 (plus varargs) is rendered into the
 *   local command buffer `sa` by vsnprintf(); `sa` is then passed to
 *   popen() -- the command-injection sink (0x43AEEC).  The runner's
 *   deterministic sink-hook post-pass rewrites that popen callsite to
 *   sink_hook_popen so the rendered command is observed and host command
 *   execution is blocked (never executed in the fuzz worker).
 *
 * Seed ABI ("bytes"):
 *   The entire fuzz input is the attacker-controlled command template
 *   (format string, a3).  Structural parameters stay valid:
 *     - s        -> writable output buffer (with a guard byte before s so
 *                   the reconstructed s[strlen(s)-1] trailing-newline read
 *                   stays in bounds even when the popen stream is empty).
 *     - a2       -> bounded read limit matching the output buffer size.
 *     - varargs  -> pointers into a writable scratch area, so fuzzed
 *                   %s / %n style specifiers cannot dereference or write
 *                   through string-literal / garbage targets.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Decompiled entry; the definition is provided by the reconstructed core
 * source compiled alongside this driver. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_4d6f2e955c2d/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_415EA0(char *s, int a2, const char *a3, ...);

#define OUT_SZ 1024u

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char fmt[1024];
  char storage[OUT_SZ + 2];
  char args_area[512];
  char *s;
  size_t fmt_len;

  if (Size == 0)
    return 0;

  /* Bounded, NUL-terminated format string derived from the fuzz bytes. */
  fmt_len = Size < sizeof(fmt) - 1 ? Size : sizeof(fmt) - 1;
  memcpy(fmt, Data, fmt_len);
  fmt[fmt_len] = '\0';

  /* Writable output buffer.  s[-1] stays inside storage, covering the
   * reconstructed `&s[strlen(s) - 1]` access for an empty stream. */
  memset(storage, 0, sizeof(storage));
  s = storage + 1;

  /* Writable vararg scratch area: valid pointers for fuzzed %s/%n
   * specifiers, zero-initialized so string reads see an empty string. */
  memset(args_area, 0, sizeof(args_area));

  sub_415EA0(s, (int)OUT_SZ, fmt,
             (char *)args_area,
             (char *)(args_area + 128),
             (char *)(args_area + 256));

  return 0;
}
