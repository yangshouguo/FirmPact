/*
 * libFuzzer driver for cgibin_fill_http_content_len
 *   contract : contract_a53383540e1e
 *   entry    : cgibin_fill_http_content_len @ 0x405838
 *   style    : bytes (entry_binding)
 *
 * The reconstructed entry parses an HTTP header block from `s`, rebuilds the
 * header in place (bounded only by the fixed buffer the caller supplied), and
 * emits a CONTENT-LENGTH line through sprintf.  The fuzz input is the header
 * block; `n` is the in-place bound used by the entry's memset.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Entry function from reconstructed.c */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_a53383540e1e/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_a53383540e1e/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int cgibin_fill_http_content_len(char *s, size_t n);

/* Runner-generated fixed-buffer firmware environment shim.  This is the only
 * agent5-callable runtime API in this contract. */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/* Modeled firmware environment defaults from firmware_state_model.json.
 * These are fixed defaults; the entry consumes the header through the bytes
 * channel, so no fuzz-byte env block parsing is performed. */
static void firmfuzz_set_modeled_env_defaults(void)
{
    firmfuzz_setenv("REQUEST_METHOD", "POST", 1);
    firmfuzz_setenv("CONTENT_TYPE", "application/x-www-form-urlencoded", 1);
    firmfuzz_setenv("CONTENT_LENGTH", "0", 1);
    firmfuzz_setenv("QUERY_STRING", "", 1);
    firmfuzz_setenv("HTTP_COOKIE", "", 1);
    firmfuzz_setenv("HTTP_SOAPACTION", "", 1);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_env_reset_case();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *buf;

    if (Size == 0)
        return 0;

    firmfuzz_set_modeled_env_defaults();

    /* The entry writes through `s` (memset + unbounded strcat rebuild), so give
     * it a writable, NUL-terminated copy of the fuzz input.  The allocation is
     * exactly Size + 1 so that an unbounded strcat rebuild past the input bound
     * is observed by the sanitizer as an out-of-bounds write in firmware logic. */
    buf = (char *)malloc(Size + 1);
    if (!buf)
        return 0;
    memcpy(buf, Data, Size);
    buf[Size] = '\0';

    cgibin_fill_http_content_len(buf, Size);

    free(buf);
    return 0;
}
