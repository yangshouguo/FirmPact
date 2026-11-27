/*
 * libFuzzer harness for reconstructed entry sub_414200 (0x414200).
 *
 * Reconstructed signature (authoritative, from core source):
 *     int sub_414200(const char *a1, char *a2, int a3);
 *
 * a1 is the shell command executed via popen(a1, "r"); a2 is the caller
 * output buffer of a3 bytes.  For command_injection fuzzing the whole
 * testcase is delivered as the command string a1.  The runner's deterministic
 * sink rewrite maps the popen callsite in the reconstructed source to
 * sink_hook_popen, which records the command argument without executing a
 * host command (no direct host sink execution is introduced here).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_0abec706abe1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_414200(const char *a1, char *a2, int a3);

#define FUZZ_CMD_MAX 4096
#define FUZZ_OUT_MAX 4096

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char command[FUZZ_CMD_MAX];
    char outbuf[FUZZ_OUT_MAX];
    size_t n;

    /* Build the NUL-terminated command string, bounded by the buffer. */
    n = (Size < (FUZZ_CMD_MAX - 1)) ? Size : (FUZZ_CMD_MAX - 1);
    if (n > 0)
        memcpy(command, Data, n);
    command[n] = '\0';

    /*
     * a3 must be >= 1: the reconstructed loop is
     * `for (i = 0; i < a3 - 1; ++i)` with unsigned i, so a3 <= 0 would
     * yield a huge iteration bound.  sizeof(outbuf) is always >= 1.
     */
    (void)sub_414200(command, outbuf, (int)sizeof(outbuf));

    return 0;
}
