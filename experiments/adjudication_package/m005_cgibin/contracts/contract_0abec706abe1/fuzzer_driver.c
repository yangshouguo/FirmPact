/*
 * libFuzzer driver for decompiled entry sub_414200
 *   contract_0abec706abe1
 *
 * Entry ABI (MIPS o32, reconstructed in phase_03/core_sources/sub_414200.c):
 *   $a0 = a1  command string handed to popen  (source of the command-injection sink)
 *   $a1 = a2  output buffer                   (structural, caller-provided)
 *   $a2 = a3  output buffer capacity          (structural, caller-provided)
 *
 * The only attacker-controlled external input is the command string passed to
 * popen().  The whole fuzz testcase is framed as that command string: it is
 * bounded and NUL-terminated, while the output buffer and its capacity are
 * kept as valid structural arguments so the source-to-sink path stays intact.
 *
 * popen is the effective sink (command_injection).  The runner deterministically
 * rewrites the popen callsite in the reconstructed source to the shared sink
 * hook runtime, so this driver must not define a sink hook or execute the
 * command itself.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition (not declared by
 * any included header in the fuzzer build). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_0abec706abe1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_414200(const char *a1, char *a2, int a3);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char command[4096];
  char output[1024];
  size_t cmd_len;

  /* Fuzz bytes are the attacker-controlled command string for popen(). */
  cmd_len = Size;
  if (cmd_len >= sizeof(command))
    cmd_len = sizeof(command) - 1;
  memcpy(command, Data, cmd_len);
  command[cmd_len] = '\0';

  /* Structural arguments remain valid: caller-owned output buffer with a
   * fixed capacity.  The command string is the only fuzz-influenced value. */
  (void)sub_414200(command, output, (int)sizeof(output));

  return 0;
}
