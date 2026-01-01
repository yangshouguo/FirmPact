/* FirmFuzz harness driver for contract_c448a7b28590 (Agent7 / Stage 7).
 *
 * Entry function : sub_40F56C
 * Signature      : int sub_40F56C(const char *a1, const char *a2)
 * Source-to-sink : sub_40F56C -> sub_40F290 -> sprintf
 *
 * sub_40F56C forwards its two source strings into the SOAP/UPnP response
 * builder sub_40F290, which formats them with sprintf("%s") into a fixed
 * 4100-byte stack buffer. The format strings themselves are constants; the
 * attacker-controlled %s payloads (a1, a2) are what overflow the stack
 * buffer (memory_corruption, primary) and reach the format sink
 * (format_string evidence).
 *
 * Testcase framing (entry_binding style "argc_argv" -- the two forwarded
 * source strings are delivered argv-style from the testcase bytes):
 *
 *     a1_string '\0' a2_string '\0' [ignored trailing bytes]
 *
 * If the buffer contains no NUL byte, the entire buffer is used as a1 and
 * a2 is empty. All scans are bounded by memchr(..., size); no strlen/strchr
 * is ever applied to an unproven data-derived pointer.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry declaration (matches reconstruction.c exactly). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_c448a7b28590/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F56C(const char *a1, const char *a2);

/* Bounded, NUL-terminated copy of [s, s+n). Returns NULL on OOM only. */
static char *firmfuzz_copy_string(const uint8_t *s, size_t n)
{
  char *p = (char *)malloc(n + 1);
  if (p == NULL)
    return NULL;
  if (n != 0)
    memcpy(p, s, n);
  p[n] = '\0';
  return p;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
  if (size == 0) {
    sub_40F56C("", "");
    return 0;
  }

  /* Split at the first NUL byte into the two forwarded source strings. */
  const uint8_t *nul = (const uint8_t *)memchr(data, '\0', size);
  size_t a1_len = (nul != NULL) ? (size_t)(nul - data) : size;
  size_t a2_off = (nul != NULL) ? (a1_len + 1) : size;
  size_t a2_len = (a2_off < size) ? (size - a2_off) : 0;

  char *a1 = firmfuzz_copy_string(data, a1_len);
  char *a2 = firmfuzz_copy_string(data + a2_off, a2_len);

  sub_40F56C(a1 != NULL ? a1 : "", a2 != NULL ? a2 : "");

  free(a1);
  free(a2);
  return 0;
}
