/*
 * libFuzzer driver for reconstructed entry sub_4148A0
 * contract : contract_860147434071
 * entry    : sub_4148A0  (0x4148a0)
 * sink     : popen       (command_injection, 0x43c17c)
 *
 * Entry signature (reconstructed):
 *   int sub_4148A0(const char *a1, char *a2, int a3);
 *       a1 -> popen(a1, "r")   (command-injection sink; a1 is propagated
 *                                unmodified -- the fuzz-controlled byte source)
 *       a2 -> output buffer    (caller-allocated writable storage)
 *       a3 -> output buffer size
 *
 * Seed ABI (bytes framing):
 *   The entire testcase is the shell command string for a1. It is copied
 *   into a bounded, NUL-terminated stack buffer and passed as a1, so every
 *   fuzz byte (including shell metacharacters / command separators) is
 *   preserved verbatim up to the first NUL or the capacity limit.
 *
 *   a2/a3 are structural, not fuzzed: a real writable stack buffer and its
 *   exact size are supplied so the pointer/size relationship stays valid.
 *
 * Runtime API / hooking notes:
 *   - The target has no getenv() reads and no environment variables in the
 *     state model, so no env shim or env-block parsing is used.
 *   - No firmfuzz_* runtime APIs are implemented or called here.
 *   - The runner performs deterministic sink-hook rewriting on the core
 *     reconstruction source (popen -> sink_hook_popen, execl -> sink_hook_execl).
 *     This driver must not define sink hooks and must not execute host
 *     commands. FIRMFUZZ_SINK_REPORT is left untouched in the real process
 *     environment.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_860147434071/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
extern int sub_4148A0(const char *a1, char *a2, int a3);

#define SUB_4148A0_CMD_MAX 2048
#define SUB_4148A0_OUT_MAX 4096

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char cmd[SUB_4148A0_CMD_MAX];
    char out[SUB_4148A0_OUT_MAX];
    size_t n;

    /* Bounded, NUL-terminated copy of the fuzz bytes into the command
     * buffer. The command string is the attacker-controlled input that
     * reaches popen(); truncation only ever happens at the capacity
     * boundary, never past the buffer. */
    if (Size >= sizeof(cmd))
        n = sizeof(cmd) - 1;
    else
        n = Size;

    if (n > 0)
        memcpy(cmd, Data, n);
    cmd[n] = '\0';

    /* out is a real writable stack buffer; pass its exact size so the
     * target's bounded read loop is well-formed. */
    (void)sub_4148A0(cmd, out, (int)sizeof(out));

    return 0;
}
