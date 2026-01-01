/*
 * libFuzzer state-aware driver for entry function sub_414334.
 *
 * Vulnerability model : command_injection
 * Effective sink      : popen(a1, "r")
 * Sink policy         : intercept_and_record_argument / block_host_execution
 *
 * The runner deterministically rewrites the reconstructed `popen(a1, "r")`
 * callsite in the core source to `sink_hook_popen(a1, "r")`, which records
 * the attacker-controlled argument and blocks host command execution. This
 * driver only supplies:
 *   a1 : attacker-controlled command string (from fuzz bytes)
 *   a2 : structurally valid output stream (FILE*) for the child-output
 *        drain loop in sub_414334.
 *
 * Testcase framing (harness_seed_abi):
 *   bytes -> command string. The first 4096 bytes are NUL-terminated into a
 *   heap buffer and passed as a1. No env block, no argv framing, no stdin.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_7e4cfde2a1a7/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int _DWORD;

/* Reconstructed definition lives in the core source; match it exactly. */
int sub_414334(const char *a1, _DWORD *a2);

#define SUB_414334_CMD_MAX 4096U

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *cmd;
    FILE *out;
    int owned;

    if (Size > SUB_414334_CMD_MAX)
        Size = SUB_414334_CMD_MAX;

    cmd = (char *)malloc(Size + 1U);
    if (cmd == NULL)
        return 0;
    memcpy(cmd, Data, Size);
    cmd[Size] = '\0';

    /*
     * a2 is a FILE* passed through the decompiler's _DWORD* typing. Keep it
     * structurally valid so the post-sink drain loop does not dereference a
     * crafted address. /dev/null keeps child output quiet; fall back to
     * stderr when the device cannot be opened.
     */
    out = fopen("/dev/null", "w");
    if (out == NULL) {
        out = stderr;
        owned = 0;
    } else {
        owned = 1;
    }

    (void)sub_414334(cmd, (_DWORD *)out);

    if (owned)
        fclose(out);
    free(cmd);
    return 0;
}
