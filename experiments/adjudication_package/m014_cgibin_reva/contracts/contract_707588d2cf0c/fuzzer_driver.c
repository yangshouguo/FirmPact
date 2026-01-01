/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry sub_40FAE0.
 *
 * Contract: contract_707588d2cf0c
 * Sink path: sub_40FAE0 (entry, 0x40fae0) -> sub_40F8A0 (0x40f8a0) -> sprintf (0x43c018)
 *
 * Reconstructed entry prototype (phase_03 core source):
 *   int sub_40FAE0(const char *a1, const char *a2);
 * Both arguments are attacker-controlled strings forwarded to sub_40F8A0,
 * where they reach the sprintf sink as "%s" arguments (a1 = service name,
 * a2 = XML namespace). Long values overflow the 4100-byte stack buffer in
 * sub_40F8A0 (memory_corruption / format_string sink).
 *
 * Entry style from runtime contract: "argc_argv" with invocation
 * "sub_40FAE0(argc, argv)". We honor that framing by building an argument
 * vector from the testcase bytes, then passing the two reconstructed
 * source-string arguments (argv[0] -> a1, argv[1] -> a2) at pointer width.
 * No pointer<->integer casts are performed on any address.
 *
 * Seed ABI (argv framing):
 *   - Testcase bytes are a sequence of NUL-terminated strings (argv).
 *   - Each string is bounded by memchr for NUL within [off, Size); a missing
 *     NUL means the string extends to end-of-input.
 *   - argv[0] -> a1 (service name, sprintf "%s")
 *   - argv[1] -> a2 (XML namespace, sprintf "%s")
 *   - Extra strings are ignored; absent strings fall back to "".
 *   - No environment variables are modeled (state model: environment_variables = []).
 *   - No filesystem fixtures are modeled (state model: filesystem_fixtures = [],
 *     sandbox disabled), so no RW/RO path handling is required.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry prototype (matches phase_03 core source). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_707588d2cf0c/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40FAE0(const char *a1, const char *a2);

#define FIRMFUZZ_MAX_ARGC 16
#define FIRMFUZZ_MAX_STR  8192

/*
 * Bounded argv construction: split testcase bytes on NUL bytes into
 * NUL-terminated strings. Every scan is bounded by (size - off); no
 * strlen/strchr/strstr is used on Data-derived pointers before proving a
 * NUL boundary inside Size.
 */
static int firmfuzz_build_argv(const uint8_t *data, size_t size,
                               char **argv, size_t max_argc)
{
    size_t argc = 0;
    size_t off = 0;

    while (off < size && argc < max_argc) {
        const uint8_t *nul = (const uint8_t *)memchr(data + off, '\0', size - off);
        size_t len;

        if (nul != NULL) {
            len = (size_t)(nul - (data + off));
        } else {
            len = size - off;
        }

        if (len > FIRMFUZZ_MAX_STR) {
            len = FIRMFUZZ_MAX_STR;
        }

        char *s = (char *)malloc(len + 1);
        if (s == NULL) {
            break;
        }
        memcpy(s, data + off, len);
        s[len] = '\0';
        argv[argc++] = s;

        if (nul == NULL) {
            break;
        }
        off = (size_t)(nul - data) + 1; /* consume exactly one NUL */
    }

    return (int)argc;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *argv[FIRMFUZZ_MAX_ARGC + 1];
    memset(argv, 0, sizeof(argv));

    int argc = firmfuzz_build_argv(Data, Size, argv, FIRMFUZZ_MAX_ARGC);

    const char *a1 = (argc >= 1) ? argv[0] : "";
    const char *a2 = (argc >= 2) ? argv[1] : "";

    sub_40FAE0(a1, a2);

    for (int i = 0; i < argc; ++i) {
        free(argv[i]);
    }

    return 0;
}
