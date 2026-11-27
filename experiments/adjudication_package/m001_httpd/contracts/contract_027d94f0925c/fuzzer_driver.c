/*
 * libFuzzer driver for reconstructed entry sub_4C9444 (command execution).
 *
 *   contract : contract_027d94f0925c
 *   entry    : sub_4C9444 @ 0x4c9444  (int sub_4C9444(const char *a1))
 *   sink     : popen @ 0x5e6d8c       (command_injection, intercept+record)
 *
 * Seed ABI (explicit, simple framing):
 *   testcase bytes -> NUL-terminated command string copied into a 4104-byte
 *   stack buffer (argument_kind/argument_size from entry_state_init) and
 *   passed as the entry's `a1` argument. The entry forwards `a1` unchanged
 *   as popen()'s first argument, so the fuzzed command reaches the sink
 *   directly. A zero-length testcase exercises the `a1 == NULL` guard.
 *
 * The caller's lock/unlock wrapping (execFormatCmdPipe @ 0x4c95bc) is
 * replayed via tpMutexLockByName / tpMutexUnlockByName. popen/printf are
 * rewritten to the runner's sink hook runtime; no host command is executed.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Entry function reconstructed in reconstruction.c. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_027d94f0925c/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4C9444(const char *a1);

/* Name-gated mutex helpers from the link-only closure (reconstruction.c). */
int tpMutexLockByName(const char *a1);
int tpMutexUnlockByName(const char *a1);

/* ---------------------------------------------------------------------------
 * agent5_generated stdin_input shim (set_input / push_stdin).
 * The entry does not consume stdin, but the shim is implemented per the
 * runtime API contract and the current testcase buffer is registered via
 * set_input for input correlation. No pointer is retained after the
 * testcase returns.
 * ------------------------------------------------------------------------- */
static const unsigned char *g_fuzz_input;
static size_t g_fuzz_size;
static size_t g_fuzz_pos;

void set_input(const unsigned char *data, size_t size)
{
    g_fuzz_input = data;
    g_fuzz_size = size;
    g_fuzz_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    /* Replace stdin bytes for reconstructed stdin consumers (bounded copy). */
    g_fuzz_input = data;
    g_fuzz_size = size;
    g_fuzz_pos = 0;
}

static void firmfuzz_reset_input_shim(void)
{
    g_fuzz_input = NULL;
    g_fuzz_size = 0;
    g_fuzz_pos = 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    set_input(data, size);

    if (size == 0)
    {
        /* Exercise the a1 == NULL guard path. */
        (void)sub_4C9444(NULL);
        firmfuzz_reset_input_shim();
        return 0;
    }

    /* Replay the caller's argument construction (entry_state_init):
     *   _BYTE v3[4104];  vsprintf(v3, fmt, va);  tpMutexLockByName(v3);
     * The command text is the fuzzed value, copied into the 4104-byte
     * stack buffer and NUL-terminated so it flows unchanged into popen(). */
    char v3[4104];
    size_t n = size;
    if (n >= sizeof(v3))
        n = sizeof(v3) - 1;
    memcpy(v3, data, n);
    v3[n] = '\0';

    tpMutexLockByName(v3);
    (void)sub_4C9444(v3);
    tpMutexUnlockByName(v3);

    firmfuzz_reset_input_shim();
    return 0;
}
