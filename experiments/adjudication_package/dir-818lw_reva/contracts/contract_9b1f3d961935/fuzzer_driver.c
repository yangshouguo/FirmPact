/*
 * libFuzzer driver for decompiled entry sub_40F60C (0x40f60c).
 *
 * Reconstructed entry signature:
 *   int sub_40F60C(const char *a1, const char *a2);
 *
 * sub_40F60C forwards both attacker-plausible strings to sub_40F330:
 *   sub_40F330(200, a1, a2, 0, 0);
 * which performs unbounded sprintf() calls into a 4100-byte stack buffer
 * ("s"). With a1 == 200 and a4/a5 == 0, the reachable sink is:
 *   sprintf(&s[v9], "<u:%sResponse xmlns:u=\"%s\" />\n", a2, a3);
 * where a2 is this entry's a1 and a3 is this entry's a2. Both strings are
 * "%s" format arguments of the sprintf sink.
 *
 * Testcase framing (bytes -> two NUL-terminated strings, argc_argv style):
 *   The testcase is split in half. The first half becomes the first string
 *   argument and the second half becomes the second string argument. Each is
 *   copied into a fixed-size stack buffer (bounded by MAX_ARG_LEN) and
 *   NUL-terminated before being passed to the entry.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_9b1f3d961935/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F60C(const char *a1, const char *a2);

#define MAX_ARG_LEN 4096u

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char s1[MAX_ARG_LEN + 1];
  char s2[MAX_ARG_LEN + 1];
  size_t half;
  size_t len1;
  size_t len2;

  if (Size == 0)
    return 0;

  half = Size / 2;

  len1 = half;
  if (len1 > MAX_ARG_LEN)
    len1 = MAX_ARG_LEN;
  if (len1 > 0)
    memcpy(s1, Data, len1);
  s1[len1] = '\0';

  len2 = Size - half;
  if (len2 > MAX_ARG_LEN)
    len2 = MAX_ARG_LEN;
  if (len2 > 0)
    memcpy(s2, Data + half, len2);
  s2[len2] = '\0';

  sub_40F60C(s1, s2);
  return 0;
}
