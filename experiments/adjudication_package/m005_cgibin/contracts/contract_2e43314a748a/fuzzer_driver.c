/*
 * LLVMFuzzerTestOneInput driver for decompiled entry sub_40F49C.
 *
 * Entry signature (reconstructed):  int sub_40F49C(const char *a1, const char *a2);
 * Data flow:
 *   sub_40F49C(a1, a2) -> sub_40F290(200, a1, a2, 0, 0)
 *   sub_40F290 builds a UPnP SOAP envelope into char s[4100] using
 *   sprintf() with a1/a2 as %s arguments, then calls printf(s) with the
 *   assembled envelope as the format string.
 *
 * Vulnerability model:
 *   - memory_corruption: attacker-controlled long a1/a2 overflow s[4100]
 *     inside sprintf().
 *   - format_string: attacker-controlled % specifiers embedded in a1/a2 are
 *     preserved in the envelope and reach printf(s).
 *
 * Seed ABI (argc_argv framing): the testcase bytes are a sequence of
 * NUL-terminated argv entries. The first two entries are passed to
 * sub_40F49C as a1 (action name) and a2 (service type URI). Parsing is
 * bounded with memchr; a missing entry is supplied as the empty string.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed definition (upnp_soap.h). Declared explicitly so the driver
 * is self-contained; the compiled core sources provide the definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_2e43314a748a/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F49C(const char *a1, const char *a2);

#define ARGV_MAX 32

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char *buf;
  const char *argv[ARGV_MAX + 1];
  int argc;
  char *cur;
  char *end;
  char *nul;
  const char *a1;
  const char *a2;

  if (Size == 0)
    return 0;

  /* Copy the testcase into a writable buffer and append a NUL so the last
   * entry without its own terminator is still a valid C string. */
  buf = (char *)malloc(Size + 1);
  if (buf == NULL)
    return 0;
  memcpy(buf, Data, Size);
  buf[Size] = '\0';

  /* Build argv by splitting on existing NUL bytes (bounded scans only). */
  argc = 0;
  cur = buf;
  end = buf + Size;
  while (cur < end && argc < ARGV_MAX)
  {
    argv[argc++] = cur;
    nul = (char *)memchr(cur, 0, (size_t)(end - cur));
    if (nul == NULL)
      break;
    cur = nul + 1;
  }
  argv[argc] = NULL;

  /* The entry forwards its two string parameters into sprintf/printf. */
  a1 = (argc >= 1) ? argv[0] : "";
  a2 = (argc >= 2) ? argv[1] : "";

  sub_40F49C(a1, a2);

  free(buf);
  return 0;
}
