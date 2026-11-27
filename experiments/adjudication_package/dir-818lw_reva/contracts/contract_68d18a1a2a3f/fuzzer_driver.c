/*
 * LibFuzzer driver for entry function sub_40F674.
 *
 * Entry signature (from reconstruction.c):
 *     int sub_40F674(const char *a1, const char *a2);
 *
 * sub_40F674 forwards a1/a2 into sub_40F330 with HTTP status 200 and null
 * a4/a5.  sub_40F330 performs successive, unbounded sprintf() calls into the
 * fixed-size 4100-byte stack buffer `s` using those caller-supplied strings:
 * this is the memory-corruption / format sink.  Both strings are
 * attacker-plausible inputs and are supplied from the fuzz input below.
 *
 * The reconstruction source is compiled and linked by the runner (it is the
 * target of the runner's deterministic sink-hook rewrite pass).  This driver
 * only declares the entry prototype and drives it with fuzzed data.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_68d18a1a2a3f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
extern int sub_40F674(const char *a1, const char *a2);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char *buf;
  char *nul;
  const char *s1;
  const char *s2;

  if (Size == 0) {
    /* Still exercise the entry once on the empty-input path. */
    sub_40F674("", "");
    return 0;
  }

  /* Copy the fuzz bytes into a mutable, doubly NUL-terminated buffer so both
   * derived strings are always NUL-terminated. */
  buf = (char *)malloc(Size + 2);
  if (buf == NULL) {
    return 0;
  }
  memcpy(buf, Data, Size);
  buf[Size] = '\0';
  buf[Size + 1] = '\0';

  /* argv-style framing: split the buffer at the first NUL byte.  s1 is the
   * first string (the whole input when no NUL is present) and s2 is the
   * second string (empty when there is no second segment).  Both pointers
   * stay within the allocation and are NUL-terminated by construction. */
  s1 = buf;
  nul = (char *)memchr(buf, '\0', Size);
  if (nul != NULL) {
    s2 = nul + 1;
  } else {
    s2 = buf + Size; /* empty string */
  }

  sub_40F674(s1, s2);

  free(buf);
  return 0;
}
