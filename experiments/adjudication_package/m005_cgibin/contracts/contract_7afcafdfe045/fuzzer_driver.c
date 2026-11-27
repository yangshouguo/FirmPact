/*
 * libFuzzer driver for reconstructed entry sub_40F4D0
 * (contract_7afcafdfe045).
 *
 * Reconstructed source-to-sink path:
 *   sub_40F4D0(const char *a1, const char *a2)
 *     -> sub_40F290(200, a1, a2, 0, 0)
 *        -> sprintf(<fixed format>, a2 /* method name */, a3 /* namespace */)
 *
 * a1 (method name) and a2 (namespace URI) are both emitted as %s through
 * sprintf into a fixed 4100-byte stack buffer.  The harness feeds
 * attacker-controlled NUL-terminated strings for both arguments so the
 * runtime sink hooks can record the format arguments and sanitizers can
 * observe the stack buffer overflow.
 *
 * No environment variables or filesystem fixtures are modeled for this
 * contract; the only input channel is raw bytes.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/* Explicit prototype matching the reconstructed entry definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_7afcafdfe045/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F4D0(const char *a1, const char *a2);

#define ARG_CAP 8192u

/*
 * Copy one bounded NUL-terminated argument out of the testcase bytes.
 * The argument ends at the first NUL byte or the end of the input;
 * the terminating NUL (if present) is consumed as the separator.
 * Parsing never reads past `size` and never writes past `dst_cap`.
 */
static size_t next_arg(const uint8_t *data, size_t size, size_t pos,
                       char *dst, size_t dst_cap)
{
  size_t i = 0;

  while (pos < size && data[pos] != 0 && i + 1 < dst_cap) {
    dst[i++] = (char)data[pos++];
  }
  dst[i] = '\0';

  if (pos < size && data[pos] == 0) {
    pos++; /* consume the argument separator NUL */
  }

  return pos;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
  char *a1;
  char *a2;
  size_t pos = 0;

  if (size == 0) {
    return 0;
  }

  a1 = (char *)malloc(ARG_CAP);
  a2 = (char *)malloc(ARG_CAP);
  if (a1 == NULL || a2 == NULL) {
    free(a1);
    free(a2);
    return 0;
  }

  /* Testcase framing: two NUL-terminated strings (arg1\0arg2\0...). */
  pos = next_arg(data, size, pos, a1, ARG_CAP);
  pos = next_arg(data, size, pos, a2, ARG_CAP);

  sub_40F4D0(a1, a2);

  free(a1);
  free(a2);
  return 0;
}
