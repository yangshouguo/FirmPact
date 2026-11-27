/*
 * libFuzzer driver for contract_14c2594946b2
 * Entry: sub_40FC18(const char *a1, const char *a2)
 *
 * The decompiled entry forwards two attacker-influenced strings to
 * sub_40F8A0, which builds a SOAP envelope via sprintf and finally
 * printf(s). The reconstructed sink (sprintf) formats a1/a2 as %s into a
 * 4100-byte stack buffer, and printf(s) later re-parses the assembled
 * buffer as a format string.
 *
 * Fuzzing framing (argc_argv style, bounded):
 *   Testcase bytes are split into NUL-terminated argv tokens.
 *   argv[0] -> a1 (service name), argv[1] -> a2 (namespace URI).
 *   Both tokens are copied into fixed, NUL-terminated storage so the
 *   callee always receives valid C strings of attacker-controlled length.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_14c2594946b2/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40FC18(const char *a1, const char *a2);

#define MAX_ARGC 2
#define MAX_ARG_LEN 16384

static char g_arg_store[MAX_ARGC][MAX_ARG_LEN + 1];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
  const char *argv[MAX_ARGC];
  int argc = 0;
  size_t off = 0;

  /* Split testcase bytes into at most two NUL-terminated tokens. */
  while (argc < MAX_ARGC && off < size)
  {
    size_t remaining = size - off;
    const uint8_t *nul = (const uint8_t *)memchr(data + off, 0, remaining);
    size_t raw_len = nul ? (size_t)(nul - (data + off)) : remaining;
    size_t len = raw_len < MAX_ARG_LEN ? raw_len : MAX_ARG_LEN;

    memcpy(g_arg_store[argc], data + off, len);
    g_arg_store[argc][len] = '\0';
    argv[argc] = g_arg_store[argc];
    argc++;

    if (!nul)
      break;

    off += raw_len + 1; /* skip token plus its terminating NUL */
  }

  /* Fill any missing arguments with empty strings. */
  while (argc < MAX_ARGC)
  {
    g_arg_store[argc][0] = '\0';
    argv[argc] = g_arg_store[argc];
    argc++;
  }

  sub_40FC18(argv[0], argv[1]);
  return 0;
}
