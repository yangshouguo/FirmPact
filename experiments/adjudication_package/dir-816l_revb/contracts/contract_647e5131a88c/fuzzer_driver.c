/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry sub_40F608.
 *
 * contract_id : contract_647e5131a88c
 * entry       : sub_40F608 (0x40f608)
 * sink        : sprintf   (0x43ad90)
 *
 * Entry binding (runtime_api_contract): style argc_argv.
 *   prototype  : int sub_40F608(const char *a1, const char *a2);
 *
 * The entry forwards its two string arguments to sub_40F290(200, a1, a2, 0, 0),
 * where they reach sprintf(...%s...) writes into a fixed 4100-byte stack
 * buffer. Both a1 and a2 are attacker-controlled %s arguments (a4/a5 are
 * hard-coded to NULL by the entry), so this driver fuzzes a1 and a2.
 *
 * Framing: bounded argv construction. Testcase bytes are copied into a
 * writable, NUL-terminated buffer and split on NUL into at most
 * FIRMFUZZ_MAX_ARGC strings; argv[0] and argv[1] are passed as a1 and a2
 * (empty-string defaults when a slot is absent).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_647e5131a88c/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F608(const char *a1, const char *a2);

#define FIRMFUZZ_MAX_INPUT 16384u
#define FIRMFUZZ_MAX_ARGC  8

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  size_t n = Size;
  if (n > FIRMFUZZ_MAX_INPUT)
    n = FIRMFUZZ_MAX_INPUT;

  /* Writable NUL-terminated copy so argv strings are valid C strings. */
  static char buf[FIRMFUZZ_MAX_INPUT + 1];
  if (n > 0)
    memcpy(buf, Data, n);
  buf[n] = '\0';

  const char *argv[FIRMFUZZ_MAX_ARGC];
  int argc = 0;

  const char *p = buf;
  const char *end = buf + n;
  while (argc < FIRMFUZZ_MAX_ARGC && p <= end) {
    argv[argc++] = p;
    if (p == end)
      break;
    const char *nul = memchr(p, '\0', (size_t)(end - p));
    if (nul == NULL)
      break; /* remaining bytes form the current (already recorded) string */
    p = nul + 1;
  }

  const char *a1 = (argc > 0) ? argv[0] : "";
  const char *a2 = (argc > 1) ? argv[1] : "";

  sub_40F608(a1, a2);

  return 0;
}
