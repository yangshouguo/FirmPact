/*
 * libFuzzer driver for decompiled entry sub_40F468.
 *
 * Reconstructed entry signature (MIPS o32):
 *   int sub_40F468(const char *a1, const char *a2);
 *
 * The entry forwards a1/a2 as the two string arguments of the UPnP/SOAP
 * responder (sub_40F290), where they are consumed by:
 *   sprintf(&s[v9], "<u:%sResponse xmlns:u=\"%s\" />\n", a2, a3);
 * with a2 == entry a1 and a3 == entry a2. Overlong fuzz-controlled strings
 * overflow the 4100-byte stack buffer (memory_corruption) and the
 * attacker-controlled %s payloads are the format-string evidence.
 *
 * Seed ABI (argv framing): the fuzz buffer is split on NUL bytes into a
 * bounded argv. The first string feeds a1 and the second feeds a2; missing
 * strings default to "". An empty input yields one empty string.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Decompiled entry prototype (matches the reconstructed definition). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_f03fe05e09ec/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F468(const char *a1, const char *a2);

#define FUZZ_MAX_INPUT 65536u
#define FUZZ_MAX_ARGV  64u

static char       fuzz_argv_storage[FUZZ_MAX_INPUT + 1u];
static char      *fuzz_argv[FUZZ_MAX_ARGV + 1u];
static const char fuzz_empty[1] = { '\0' };

static void fuzz_build_argv(const uint8_t *data, size_t size)
{
    size_t n = size;
    if (n > FUZZ_MAX_INPUT) {
        n = FUZZ_MAX_INPUT;
    }
    memcpy(fuzz_argv_storage, data, n);
    fuzz_argv_storage[n] = '\0';

    size_t idx = 0;
    size_t off = 0;
    while (idx < FUZZ_MAX_ARGV && off <= n) {
        fuzz_argv[idx++] = &fuzz_argv_storage[off];
        const char *nul = (const char *)memchr(&fuzz_argv_storage[off],
                                               '\0',
                                               (n - off) + 1u);
        if (nul == NULL) {
            break;
        }
        off = (size_t)(nul - fuzz_argv_storage) + 1u;
    }
    fuzz_argv[idx] = NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    fuzz_build_argv(data, size);

    const char *a1 = (fuzz_argv[0] != NULL) ? fuzz_argv[0] : fuzz_empty;
    const char *a2 = (fuzz_argv[1] != NULL) ? fuzz_argv[1] : fuzz_empty;

    sub_40F468(a1, a2);
    return 0;
}
