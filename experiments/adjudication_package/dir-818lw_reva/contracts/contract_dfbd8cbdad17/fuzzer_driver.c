/*
 * libFuzzer driver for reconstructed entry function sub_40F5D8
 * contract_dfbd8cbdad17
 *
 * Entry:  int sub_40F5D8(const char *a1, const char *a2)
 * Sink:   sprintf (unbounded write into the fixed 4100-byte stack buffer in
 *         sub_40F330) using attacker-influenced %s arguments forwarded by
 *         the entry function.
 *
 * Testcase framing (argc_argv / argv fuzzing): the fuzz input is split on
 * NUL bytes into a bounded argv array. argv[0] and argv[1] are passed as the
 * two const char* entry arguments, matching the reconstructed prototype and
 * the runtime contract's entry invocation (sub_40F5D8(argc, argv) with the
 * two forwarded strings). Inputs with no NUL byte map to a single long first
 * string, which drives the sprintf overflow directly.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_dfbd8cbdad17/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F5D8(const char *a1, const char *a2);

#define FIRMFUZZ_MAX_ARGC 16

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *buf;
    const char *argv[FIRMFUZZ_MAX_ARGC + 1];
    int argc = 0;
    size_t off = 0;
    const char *a1;
    const char *a2;

    /* Copy the testcase into a NUL-terminated buffer so every argv element
       is a valid C string regardless of whether the input ends with NUL. */
    buf = (char *)malloc(Size + 1);
    if (!buf)
        return 0;
    if (Size)
        memcpy(buf, Data, Size);
    buf[Size] = '\0';

    /* Split the bounded copy on NUL bytes into an argv array. */
    while (argc < FIRMFUZZ_MAX_ARGC && off <= Size) {
        const char *nul;

        argv[argc++] = buf + off;
        nul = memchr(buf + off, '\0', Size - off);
        if (!nul)
            break;
        off = (size_t)(nul - buf) + 1;
    }
    argv[argc] = NULL;

    /* The entry forwards two attacker-controlled strings into sub_40F330. */
    a1 = (argc > 0) ? argv[0] : "";
    a2 = (argc > 1) ? argv[1] : "";

    sub_40F5D8(a1, a2);

    free(buf);
    return 0;
}
