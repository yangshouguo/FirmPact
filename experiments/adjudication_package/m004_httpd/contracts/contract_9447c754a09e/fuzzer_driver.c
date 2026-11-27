/*
 * libFuzzer driver for sub_411700 (0x411700).
 *
 * Reconstructed path:
 *   sub_411700(char *format, ...)
 *     -> vsnprintf(s, 0x400u, format, arg)
 *     -> system(s)
 *
 * Vulnerability model: command_injection (format string feeds a shell
 * command; original classes format_string / memory_corruption). The fuzz
 * input is mapped to the attacker-controlled format string plus a small set
 * of variadic arguments so both the format-string surface and the
 * execution-sink surface are exercised.
 *
 * The runner's deterministic sink-rewrite post-pass rewrites the `system`
 * callsite in the reconstructed core source to the shared sink hook runtime.
 * This driver therefore must not (and does not) call system() directly and
 * emits no fixed per-testcase sink observations.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m004_httpd/contracts/contract_9447c754a09e/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_411700(char *format, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  if (Size == 0)
    return 0;

  /* NUL-terminated attacker-controlled format string. */
  char *fmt = (char *)malloc(Size + 1);
  if (fmt == NULL)
    return 0;
  memcpy(fmt, Data, Size);
  fmt[Size] = '\0';

  /* Variadic arguments derived from the same fuzz bytes so %s/%d/%x/%c/%n
   * style specifiers expand attacker-controlled values into the command
   * buffer. arg_n_storage is real storage for %n writes (never the address
   * of an extern/global pointer). */
  int arg_int = 0;
  if (Size >= sizeof(arg_int))
    memcpy(&arg_int, Data, sizeof(arg_int));

  int arg_n_storage = 0x41414141;
  char *arg_str2 = fmt + (Size / 2);

  (void)sub_411700(fmt, arg_str2, arg_int, &arg_n_storage, arg_int, fmt);

  free(fmt);
  return 0;
}
