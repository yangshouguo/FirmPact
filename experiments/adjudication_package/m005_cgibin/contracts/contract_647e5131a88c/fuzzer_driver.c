/*
 * libFuzzer driver for reconstructed entry sub_40F608
 * contract_id : contract_647e5131a88c
 * path        : sub_40F608 -> sub_40F290 -> sprintf
 *
 * Entry binding (runtime_api_contract):
 *   prototype : int sub_40F608(const char *a1, const char *a2);
 *   style     : argc_argv
 *   invocation: sub_40F608(argc, argv);
 *
 * The decompiled entry consumes two NUL-terminated strings (a1, a2) and
 * forwards them verbatim to sub_40F290(200, a1, a2, 0, 0), where they reach
 * sprintf("%s") writes into a 4100-byte stack buffer (char s[4100]). The
 * reconstructed signature is the source of truth for what the two parameter
 * slots carry, so the harness frames the fuzz input as an argv-style sequence
 * of NUL-terminated strings and passes the first two as a1/a2. This keeps
 * attacker-controlled content and length flowing into the format sink without
 * narrowing or fabricating pointer arguments.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_647e5131a88c/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F608(const char *a1, const char *a2);

/*
 * Boundedly extract the next NUL-terminated segment of the fuzz input.
 * Uses memchr with an explicit remaining-length bound; never strlen/strchr on
 * Data-derived pointers before proving a NUL boundary inside Size.
 */
static char *firmfuzz_next_arg(const uint8_t *data, size_t size, size_t *off)
{
  if (*off >= size)
    return NULL;

  size_t start = *off;
  size_t remaining = size - start;
  const uint8_t *nul = (const uint8_t *)memchr(data + start, '\0', remaining);
  size_t len = nul ? (size_t)(nul - (data + start)) : remaining;

  char *s = (char *)malloc(len + 1);
  if (!s)
    return NULL;
  if (len)
    memcpy(s, data + start, len);
  s[len] = '\0';

  *off = start + len + (nul ? 1 : 0);
  return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
  size_t off = 0;
  char *a1 = firmfuzz_next_arg(data, size, &off);
  char *a2 = firmfuzz_next_arg(data, size, &off);

  sub_40F608(a1 ? a1 : "", a2 ? a2 : "");

  free(a1);
  free(a2);
  return 0;
}
