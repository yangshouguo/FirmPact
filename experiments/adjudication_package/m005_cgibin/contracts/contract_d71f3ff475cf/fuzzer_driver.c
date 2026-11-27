/*
 * LLVMFuzzerTestOneInput driver for reconstructed firmware entry
 *   weblogin_log  (contract_d71f3ff475cf, effective sink: strcpy)
 *
 * Entry prototype (recovered, 32-bit MIPS o32 image):
 *   int weblogin_log(int a1, int a2)
 *     a1 = status code (int)
 *     a2 = tainted "client address" string pointer, passed at int width due
 *          to the decompiler's pointer<->int round trip.
 *
 * Sink path: when a2 is non-NULL and starts with "::ffff:", weblogin_log
 * performs `strcpy(s, (const char *)a2)` into a 40-byte stack buffer `s`.
 * A tainted a2 longer than 39 bytes overflows `s` (memory corruption).
 *
 * Input mapping (state model input_channels[0]: kind "bytes", semantic role
 * "unknown_external_input"): the raw fuzz bytes are copied into a writable,
 * NUL-terminated heap buffer and passed as a2. weblogin_log also writes back
 * into a2 (it zeroes the first four bytes and re-copies `s + 7`), so the
 * buffer must be writable and owned by the driver for the full call.
 *
 * The driver reproduces the recovered caller shape `weblogin_log(v6,
 * (int)v10)`; v6 (a1) is the authentication/status result and v10 (a2) is the
 * getenv-supplied address string. Modeled environment defaults are installed
 * via the runner-generated fixed-buffer shim.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry definition (core_sources/weblogin_log.c). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_d71f3ff475cf/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int weblogin_log(int a1, int a2);

/* Runner-generated fixed-buffer firmware environment shim (agent5 callable). */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_env_reset_case();
    int a1;
    char *a2_buf;

    /* Modeled firmware environment defaults (state model: fixed, non-fuzzable). */
    firmfuzz_setenv("REQUEST_METHOD", "POST", 1);
    firmfuzz_setenv("REQUEST_URI", "", 1);
    firmfuzz_setenv("HTTP_HOST", "", 1);
    firmfuzz_setenv("SERVER_PORT", "", 1);
    firmfuzz_setenv("HTTP_REFERER", "", 1);

    /* a1: status code, derived from the first four fuzz bytes when present.
     * Not consumed from the string input, so the whole buffer stays available
     * for a2 (maximizes reachable strcpy overflow length). */
    a1 = -1;
    if (Size >= sizeof(a1))
        memcpy(&a1, Data, sizeof(a1));

    /* a2: writable, NUL-terminated tainted string (whole remaining input). */
    a2_buf = (char *)malloc(Size + 1);
    if (!a2_buf)
        return 0;
    if (Size)
        memcpy(a2_buf, Data, Size);
    a2_buf[Size] = '\0';

    /* Reproduce the recovered caller invocation. a2 is typed at pointer width
     * (intptr_t) and handed to the reconstructed `int a2` parameter, matching
     * the o32 ABI of the 32-bit firmware image. */
    weblogin_log(a1, (intptr_t)a2_buf);

    free(a2_buf);
    return 0;
}
