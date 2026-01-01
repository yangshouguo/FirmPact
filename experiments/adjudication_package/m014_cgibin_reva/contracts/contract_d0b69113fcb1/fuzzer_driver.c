/*
 * libFuzzer driver for entry function sub_40FBB0 (contract_d0b69113fcb1).
 *
 * Entry binding (runtime_api_contract):
 *   style      : argc_argv
 *   prototype  : int sub_40FBB0(const char *a1, const char *a2);
 *
 * sub_40FBB0 forwards its two string arguments to
 *   sub_40F8A0(200, a1, a2, 0, 0),
 * which formats them via sprintf("%s") into a fixed 4100-byte stack buffer
 * (memory-corruption / format-string sink).
 *
 * Framing (harness_seed_abi): the testcase bytes are split into NUL-terminated
 * argv-style argument strings. The first two arguments are forwarded to the
 * entry function; each is bounded to FIRMFUZZ_ARG_MAX bytes and always
 * NUL-terminated, so the harness itself never overflows its own buffers.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_d0b69113fcb1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40FBB0(const char *a1, const char *a2);

#define FIRMFUZZ_ARG_MAX 4096

/*
 * Copy the next NUL-terminated argument starting at *pos into out
 * (bounded to out_cap - 1 bytes, always NUL-terminated). Advances *pos
 * past the terminating NUL if one exists, otherwise to Size.
 */
static void firmfuzz_next_arg(const uint8_t *data, size_t size, size_t *pos,
                              char *out, size_t out_cap)
{
    size_t start = *pos;
    size_t end = start;

    while (end < size && data[end] != '\0')
        end++;

    size_t len = end - start;
    if (len > out_cap - 1)
        len = out_cap - 1;
    if (len > 0)
        memcpy(out, data + start, len);
    out[len] = '\0';

    *pos = (end < size) ? (end + 1) : size;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char args[2][FIRMFUZZ_ARG_MAX];
    const char *argv[2] = { args[0], args[1] };
    size_t pos = 0;

    firmfuzz_next_arg(Data, Size, &pos, args[0], sizeof(args[0]));
    firmfuzz_next_arg(Data, Size, &pos, args[1], sizeof(args[1]));

    /* Entry invocation: forward the first two argument strings. */
    sub_40FBB0(argv[0], argv[1]);

    return 0;
}
