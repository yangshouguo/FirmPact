/*
 * FirmFuzz libFuzzer driver for entry: cli_get_val (0x41be60)
 *
 * Entry binding (runtime_api_contract): style "bytes".
 * Reconstructed definition:
 *   ssize_t cli_get_val(void *buf, size_t nbytes, const char *a3, ...);
 *
 * Source-to-sink slice: cli_get_val -> open().
 *   - cli_get_val renders the variadic format string a3 into a 256-byte stack
 *     buffer `s` via vsnprintf(), then passes `s` to open(s, 0).
 *   - The attacker-controlled value is therefore the format string a3, which
 *     becomes the open() path (path_traversal / arbitrary_file_access sink).
 *   - The caller (sub_40D324) allocates a 32-byte stack buffer for buf and
 *     the state model reports argument_kind=stack_buffer, argument_size=32, so
 *     the driver reproduces that object and passes nbytes = sizeof(buf).
 *
 * Seed ABI: raw testcase bytes -> bounded, NUL-terminated format string (a3).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <sys/types.h>

/* Reconstructed entry definition; body is linked from phase_03/core_sources. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_4b0f44945111/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
ssize_t cli_get_val(void *buf, size_t nbytes, const char *a3, ...);

/*
 * Agent5-generated stdin shim (runtime_api_contract: stdin_input capability,
 * set_input / push_stdin). The reconstructed entry does not consume stdin
 * directly (it reads from the fd returned by open()), so the shim only stores
 * the current testcase buffer. It is refreshed at the start of every testcase
 * and is never dereferenced after the testcase returns.
 */
static const unsigned char *firmfuzz_stdin_buf = NULL;
static size_t firmfuzz_stdin_len = 0;
static size_t firmfuzz_stdin_pos = 0;

void set_input(const unsigned char *data, size_t size)
{
  firmfuzz_stdin_buf = data;
  firmfuzz_stdin_len = size;
  firmfuzz_stdin_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  firmfuzz_stdin_buf = data;
  firmfuzz_stdin_len = size;
  firmfuzz_stdin_pos = 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  set_input(Data, Size);

  /* Bound and NUL-terminate the fuzz bytes into the format-string slot. */
  char fmt[257];
  size_t n = (Size < sizeof(fmt) - 1) ? Size : (sizeof(fmt) - 1);
  if (n > 0) {
    memcpy(fmt, Data, n);
  }
  fmt[n] = '\0';

  /* Reproduce the caller's 32-byte stack buffer for buf. */
  char buf[32];

  cli_get_val(buf, sizeof(buf), fmt);
  return 0;
}
