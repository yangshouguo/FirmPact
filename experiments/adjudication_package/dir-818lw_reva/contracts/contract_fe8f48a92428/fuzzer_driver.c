#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * Fuzzer driver for sub_414330 (command_injection via popen).
 *
 * Reconstructed signature (source of truth from core source):
 *     int sub_414330(const char *a1, char *a2, int a3);
 *
 *   a1 : shell command string  -- attacker-controlled source (fuzz bytes)
 *   a2 : caller-supplied output buffer for captured stdout
 *   a3 : size of a2
 *
 * sub_414330() passes a1 directly to popen(a1, "r"), so the testcase bytes
 * are used verbatim as the shell command.  Shell metacharacters (;, |, &, $,
 * `, newline, etc.) are deliberately preserved so they reach the
 * command-injection sink.
 *
 * The runner rewrites the popen() callsite in the reconstructed firmware to
 * sink_hook_popen(), which records the sink observation and blocks host
 * command execution.  This driver never calls popen() itself and emits no
 * fixed sink observations: sink reporting is the runner's job.
 */

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_fe8f48a92428/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_414330(const char *a1, char *a2, int a3);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char cmd[512];   /* NUL-terminated command string built from fuzz bytes */
  char out[512];   /* caller-supplied output buffer (structural, fixed) */
  size_t n;

  if (Size >= sizeof(cmd))
    n = sizeof(cmd) - 1;
  else
    n = Size;

  memcpy(cmd, Data, n);
  cmd[n] = '\0';

  (void)sub_414330(cmd, out, (int)sizeof(out));

  return 0;
}
