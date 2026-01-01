/*
 * State-aware libFuzzer driver for decompiled entry function sub_40FBE4.
 *
 * Reconstructed entry signature (from phase_03 core source):
 *   int sub_40FBE4(const char *a1, const char *a2)
 *   {
 *     sub_40F8A0(200, a1, a2, 0, 0);
 *     return 0;
 *   }
 *
 * Both string arguments flow into sub_40F8A0 -> sprintf as attacker-controlled
 * %s expansions inside a fixed 4100-byte stack buffer `s`, so over-long
 * fuzzed strings reach the sink and trigger the memory-corruption /
 * format-argument observation.
 *
 * Harness seed ABI (argc/argv style framing of the two entry strings):
 *   argv[0] = Data[0 .. sep)            (first NUL-separated field)
 *   argv[1] = Data[sep+1 .. Size)       (remainder after first NUL)
 *   If Data contains no NUL byte, the buffer is split at its midpoint so both
 *   arguments still receive attacker-controlled bytes.
 *   Each argument is copied into its own NUL-terminated allocation before the
 *   entry call, so the strings are valid C strings of full input length.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

/* Entry prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_5f7346328226/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40FBE4(const char *a1, const char *a2);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *argv[2];
    const uint8_t *nul;
    size_t sep;
    size_t len1;
    size_t len2;

    if (Size == 0)
        return 0;

    /* Bounded scan for the first NUL byte separating the two arguments. */
    nul = (const uint8_t *)memchr(Data, '\0', Size);
    if (nul != NULL) {
        sep = (size_t)(nul - Data);
        len1 = sep;
        len2 = Size - sep - 1;
    } else {
        /* No separator: split at the midpoint so both strings get data. */
        sep = Size / 2;
        len1 = sep;
        len2 = Size - sep;
    }

    argv[0] = (char *)malloc(len1 + 1);
    argv[1] = (char *)malloc(len2 + 1);
    if (argv[0] == NULL || argv[1] == NULL) {
        free(argv[0]);
        free(argv[1]);
        return 0;
    }

    memcpy(argv[0], Data, len1);
    argv[0][len1] = '\0';

    memcpy(argv[1], Data + (nul != NULL ? sep + 1 : sep), len2);
    argv[1][len2] = '\0';

    sub_40FBE4(argv[0], argv[1]);

    free(argv[0]);
    free(argv[1]);
    return 0;
}
