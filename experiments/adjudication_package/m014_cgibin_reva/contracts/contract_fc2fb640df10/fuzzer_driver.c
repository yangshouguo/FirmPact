#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * libFuzzer driver for m014_cgibin_reva / sub_40FB7C.
 *
 * Entry binding (runtime_api_contract.json):
 *   style      : argc_argv
 *   prototype  : int sub_40FB7C(const char *a1, const char *a2);
 *
 * sub_40FB7C forwards its two string arguments into sub_40F8A0, which
 * formats a SOAP response into a fixed 4100-byte stack buffer via sprintf
 * (memory_corruption / format_string sink). The harness frames the fuzz
 * bytes as an argv (NUL-terminated strings), passes the first two argument
 * strings as a1/a2, and keeps them reachable so the runner's sink hooks can
 * record the format arguments and any sanitizer crash.
 */

/* Defined in the reconstructed core source (reconstructed.c). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_fc2fb640df10/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40FB7C(const char *a1, const char *a2);

/*
 * Build an argv array from the fuzz input.
 *
 * The input is a sequence of NUL-terminated strings; every NUL-terminated
 * region becomes one argument. argv[0] is a fixed program name, and
 * fuzz-derived tokens fill argv[1..].
 */
static char **build_argv(const uint8_t *data, size_t size, int *argc_out)
{
    /* Upper bound: worst case one token per byte, plus the fixed argv[0]. */
    size_t cap = size + 2;
    char **argv = (char **)calloc(cap, sizeof(char *));
    if (argv == NULL) {
        *argc_out = 0;
        return NULL;
    }

    static char prog_name[] = "fuzz";
    argv[0] = prog_name;

    int argc = 1;
    size_t off = 0;
    while (off < size && (size_t)argc + 1 < cap) {
        const void *nul = memchr(data + off, '\0', size - off);
        size_t len;
        if (nul != NULL) {
            len = (size_t)((const uint8_t *)nul - (data + off));
        } else {
            len = size - off;
        }

        char *tok = (char *)malloc(len + 1);
        if (tok == NULL)
            break;
        memcpy(tok, data + off, len);
        tok[len] = '\0';
        argv[argc++] = tok;

        if (nul != NULL) {
            off += len + 1;
        } else {
            off = size;
        }
    }

    *argc_out = argc;
    return argv;
}

static void free_argv(char **argv, int argc)
{
    if (argv == NULL)
        return;
    /* argv[0] points to a static buffer; only fuzz-derived tokens are heap. */
    for (int i = 1; i < argc; i++)
        free(argv[i]);
    free(argv);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    int argc = 0;
    char **argv = build_argv(data, size, &argc);

    /* Keep the two SOAP arguments reachable and non-NULL. */
    const char *a1 = (argv != NULL && argc > 1) ? argv[1] : "";
    const char *a2 = (argv != NULL && argc > 2) ? argv[2] : "";

    sub_40FB7C(a1, a2);

    free_argv(argv, argc);
    return 0;
}
