/*
 * LLVMFuzzerTestOneInput driver for entry sub_40FB14.
 *
 * Entry signature (phase_03 core_sources/reconstruction.c):
 *     int sub_40FB14(const char *a1, const char *a2);
 *
 * sub_40FB14 forwards a1/a2 into sub_40F8A0, which accumulates a SOAP
 * response body into a stack buffer via successive sprintf calls and then
 * emits the accumulated buffer with printf(s). Because a1/a2 are embedded
 * into the emitted buffer, attacker-controlled '%' specifiers in those
 * strings reach the printf(s) sink (format string) and oversized strings
 * overflow the stack buffer (memory corruption).
 *
 * This driver derives up to two NUL/newline-separated string arguments from
 * the libFuzzer input using bounded scans only, and passes them to the entry.
 * No environment variables, filesystem fixtures, or forbidden runtime APIs
 * are touched; sink observation is performed by the runner-injected hook
 * runtime.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry (defined in phase_03 core_sources/reconstruction.c). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_46bb27582d7f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40FB14(const char *a1, const char *a2);

#define FIRMFUZZ_MAX_ARGS 16

/*
 * Bounded split of Data into NUL/newline separated arguments.
 * Returns the number of materialized arguments. Each output entry is a
 * NUL-terminated heap buffer that the caller must free.
 */
static size_t firmfuzz_split_args(const uint8_t *data, size_t size,
                                  char *out[], size_t max_args)
{
    size_t argc = 0;
    size_t pos = 0;

    while (pos < size && argc < max_args) {
        /* skip leading separators */
        while (pos < size &&
               (data[pos] == '\0' || data[pos] == '\n' ||
                data[pos] == '\r' || data[pos] == ' ' ||
                data[pos] == '\t')) {
            pos++;
        }
        if (pos >= size) {
            break;
        }

        size_t start = pos;
        while (pos < size && data[pos] != '\0' &&
               data[pos] != '\n' && data[pos] != '\r') {
            pos++;
        }
        size_t len = pos - start;

        char *arg = (char *)malloc(len + 1);
        if (arg == NULL) {
            break;
        }
        if (len > 0) {
            memcpy(arg, data + start, len);
        }
        arg[len] = '\0';
        out[argc++] = arg;

        /* consume the separator that terminated this token, if any */
        if (pos < size) {
            pos++;
        }
    }

    return argc;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    if (Size == 0) {
        return 0;
    }

    char *argv_storage[FIRMFUZZ_MAX_ARGS];
    size_t argc = firmfuzz_split_args(Data, Size, argv_storage,
                                      FIRMFUZZ_MAX_ARGS);

    static const char empty_str[] = "";
    const char *a1 = empty_str;
    const char *a2 = empty_str;

    if (argc >= 1) {
        a1 = argv_storage[0];
    }
    if (argc >= 2) {
        a2 = argv_storage[1];
    }

    /* Entry invocation: sub_40FB14(a1, a2) */
    (void)sub_40FB14(a1, a2);

    for (size_t i = 0; i < argc; i++) {
        free(argv_storage[i]);
    }

    return 0;
}
