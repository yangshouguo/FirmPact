/*
 * libFuzzer harness for reconstructed entry sub_40F5D4.
 *
 * contract_id : contract_9c00f7851f25
 * entry       : sub_40F5D4
 * path        : sub_40F5D4 -> sub_40F290 -> sprintf (sink)
 *
 * The reconstructed entry takes two attacker-influenced strings:
 *   a1 = SOAP action/service string
 *   a2 = SOAP namespace string
 * and forwards them unchanged into sub_40F290, where successive sprintf()
 * calls format them into the fixed stack buffer s[4100] (unbounded -> stack
 * overflow, the memory-corruption sink).
 *
 * Testcase framing (argv-style, bounded): the fuzz input is a sequence of
 * NUL-terminated strings. The first element is the action string, the second
 * element is the namespace string. Each element is copied into a bounded
 * NUL-terminated local buffer, so the two "%s" sink arguments are fully
 * attacker-controlled while remaining valid NUL-terminated pointers.
 *
 * No environment variables, filesystem fixtures, or sockets are modeled for
 * this contract; no runtime APIs are required. FIRMFUZZ_SINK_REPORT and other
 * runner control variables are left untouched in the real process environment.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Prototype matching the reconstructed definition in reconstruction.c. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_9c00f7851f25/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F5D4(const char *a1, const char *a2);

/* Upper bound on each attacker-controlled string (large enough to overflow
 * the 4100-byte stack buffer inside sub_40F290). */
#define FIRMFUZZ_MAX_STR 8192u

/*
 * Copy one bounded, NUL-terminated argv-style element from the fuzz input.
 * Returns the offset immediately after the element's terminating NUL byte
 * (consuming exactly one terminator). Never reads past `size`.
 */
static size_t firmfuzz_next_arg(const uint8_t *data, size_t size, size_t off,
                                char *out, size_t out_cap)
{
  size_t i = 0;

  while (off < size && data[off] != 0u && (i + 1u) < out_cap) {
    out[i++] = (char)data[off++];
  }
  out[i] = '\0';

  if (off < size && data[off] == 0u) {
    off++; /* consume the element terminator */
  }

  return off;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
  char action[FIRMFUZZ_MAX_STR];
  char ns[FIRMFUZZ_MAX_STR];
  size_t off = 0;

  off = firmfuzz_next_arg(data, size, off, action, sizeof(action));
  (void)off;
  firmfuzz_next_arg(data, size, off, ns, sizeof(ns));

  sub_40F5D4(action, ns);

  return 0;
}
