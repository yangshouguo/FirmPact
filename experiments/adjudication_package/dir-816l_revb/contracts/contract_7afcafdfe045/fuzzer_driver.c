/*
 * State-aware libFuzzer driver for entry function sub_40F4D0 (0x40f4d0).
 *
 * contract_id : contract_7afcafdfe045
 * entry       : sub_40F4D0 (int sub_40F4D0(const char *a1, const char *a2))
 * sink        : sprintf (0x43ad90)
 *
 * sub_40F4D0 forwards its two string arguments into sub_40F290, which builds
 * a UPnP/SOAP HTTP response body into a fixed 4100-byte stack buffer using
 * successive sprintf() calls.  Both attacker-controlled strings are written
 * via "%s" without length bounds, so the overflow / format sink is driven by
 * the length and content of a1 and a2.
 *
 * Seed ABI (testcase bytes -> two NUL-terminated strings):
 *   a1 = bytes [0, NUL)    (first NUL-terminated token, bounded by Size)
 *   a2 = bytes (NUL, Size) (remainder, terminated by end of input)
 *   If no NUL byte is present: a1 = all bytes, a2 = "".
 *
 * The entry is invoked as sub_40F4D0(a1, a2), matching the reconstructed
 * prototype exactly.  No environment, filesystem, or socket state is modeled
 * for this target (input channel is raw bytes), and no sink hook definitions
 * are provided here -- the runner injects the sink-hook runtime.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Explicit prototype matching the reconstructed entry definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_7afcafdfe045/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F4D0(const char *a1, const char *a2);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  const uint8_t *nul;
  size_t len1;
  size_t off2;
  size_t len2;
  char *a1;
  char *a2;

  if (Size == 0)
  {
    /* Exercise the fixed-path SOAP envelope with empty strings. */
    sub_40F4D0("", "");
    return 0;
  }

  /* Locate the first NUL byte that separates the two string arguments. */
  nul = (const uint8_t *)memchr(Data, 0, Size);
  if (nul != NULL)
  {
    len1 = (size_t)(nul - Data);
    off2 = len1 + 1;              /* skip exactly one NUL separator */
  }
  else
  {
    len1 = Size;
    off2 = Size;
  }
  len2 = Size - off2;

  a1 = (char *)malloc(len1 + 1);
  a2 = (char *)malloc(len2 + 1);
  if (a1 == NULL || a2 == NULL)
  {
    free(a1);
    free(a2);
    return 0;
  }

  memcpy(a1, Data, len1);
  a1[len1] = '\0';
  memcpy(a2, Data + off2, len2);
  a2[len2] = '\0';

  sub_40F4D0(a1, a2);

  free(a1);
  free(a2);
  return 0;
}
