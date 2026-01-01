/* LLVMFuzzerTestOneInput driver for reconstructed entry:
 *   cgibin_fill_http_content_len(char *a1, size_t a2)
 *
 * Entry binding (runtime_api_contract): style = "bytes".
 * The fuzzed bytes are passed directly as the HTTP content buffer and
 * its size, matching the runner-provided invocation:
 *   cgibin_fill_http_content_len(Data, Size);
 *
 * Sink: strcat (memory_corruption).  The entry clears the buffer with
 * memset(a1, 0, a2) and re-emits parsed headers plus the body via
 * strcat(a1, ...) calls.  libFuzzer owns the mutable input buffer, so an
 * output that exceeds Size is observed by ASan as a heap-buffer-overflow
 * with the crash stack inside the firmware logic.
 */

#include <stddef.h>
#include <stdint.h>

/* Reconstructed entry function (defined in the core source). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-865l_reva/contracts/contract_296f6c8c9a9a/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int cgibin_fill_http_content_len(char *a1, size_t a2);

/* Runner-provided fixed-buffer firmware environment shim.
 * (runner_generated; prototype from runtime_api_contract.) */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_env_reset_case();
  /* Model the CGI request environment defaults from the firmware state
     model.  The reconstructed entry consumes Data directly as the HTTP
     content buffer, so these are the fixed modeled defaults. */
  firmfuzz_setenv("REQUEST_METHOD", "POST", 1);
  firmfuzz_setenv("CONTENT_TYPE", "application/x-www-form-urlencoded", 1);
  firmfuzz_setenv("CONTENT_LENGTH", "0", 1);
  firmfuzz_setenv("QUERY_STRING", "", 1);
  firmfuzz_setenv("HTTP_COOKIE", "", 1);
  firmfuzz_setenv("HTTP_SOAPACTION", "", 1);

  /* Empty input is uninteresting: the entry returns -1 on a leading NUL.
     Guarding also avoids any doubt about Data[0] for a zero-length unit. */
  if (Size == 0)
    return 0;

  cgibin_fill_http_content_len((char *)Data, Size);

  return 0;
}
