/*
 * libFuzzer driver for entry function sub_403380 (contract_e44b9f929ecd).
 *
 * Entry signature (reconstructed):
 *     int __fastcall sub_403380(const char *a1, FILE *a2);
 *
 *   a1 -> file path consumed by the open() sink (attacker-controlled,
 *         path_traversal / arbitrary_file_access target).
 *   a2 -> output FILE* stream receiving file contents (fwrite target).
 *
 * Harness seed ABI (explicit, simple framing):
 *   - The full testcase buffer is treated as the argv_path string (a1).
 *     It is bounded, copied, and NUL-terminated before being passed to the
 *     entry.  A NUL byte inside the testcase terminates the path at the
 *     same point open() would.
 *   - The same testcase buffer is also registered with the agent5 stdin
 *     shim (set_input) so any reconstructed stdin consumer observes the
 *     fuzz bytes.  sub_403380 itself does not read stdin.
 *
 * The runner performs deterministic sink-hook enforcement: the target's
 * open() callsite is rewritten to the shared firmfuzz sink hook runtime
 * (sink_hook_open).  This driver does not define or call any sink hook,
 * does not execute the open() sink directly, and preserves
 * FIRMFUZZ_SINK_REPORT untouched in the real process environment.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Explicit prototype matching the reconstructed entry definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_e44b9f929ecd/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_403380(const char *a1, FILE *a2);

/* ----------------------------------------------------------------------
 * Agent5-generated stdin input shim (stdin_input capability).
 *   set_input   : store current testcase buffer and reset read cursor.
 *   push_stdin  : append (bounded) stdin bytes.
 * Both copy bytes out of the fuzzer-owned buffer; no pointer is retained
 * after the testcase returns.
 * -------------------------------------------------------------------- */
#define FIRMFUZZ_STDIN_CAP 8192u

static unsigned char g_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t g_stdin_len = 0;
static size_t g_stdin_cur = 0;

void set_input(const unsigned char *data, size_t size)
{
    if (data == NULL || size == 0) {
        g_stdin_len = 0;
        g_stdin_cur = 0;
        return;
    }
    if (size > FIRMFUZZ_STDIN_CAP) {
        size = FIRMFUZZ_STDIN_CAP;
    }
    memcpy(g_stdin_buf, data, size);
    g_stdin_len = size;
    g_stdin_cur = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    if (data == NULL || size == 0) {
        return;
    }
    if (g_stdin_len >= FIRMFUZZ_STDIN_CAP) {
        return;
    }
    if (size > FIRMFUZZ_STDIN_CAP - g_stdin_len) {
        size = FIRMFUZZ_STDIN_CAP - g_stdin_len;
    }
    memcpy(g_stdin_buf + g_stdin_len, data, size);
    g_stdin_len += size;
}

/* Bounded path buffer: keeps the argv_path argument off the stack's raw
 * testcase and guarantees NUL termination without strlen on Data. */
#define FIRMFUZZ_PATH_CAP 4096u
static char g_path_buf[FIRMFUZZ_PATH_CAP];

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    FILE *out;

    /* Feed the reconstructed stdin consumer shim (contract requires
     * implement_and_call for set_input). */
    set_input(Data, Size);

    /* Build the bounded, NUL-terminated path from the testcase bytes. */
    if (Size >= FIRMFUZZ_PATH_CAP) {
        Size = FIRMFUZZ_PATH_CAP - 1;
    }
    memcpy(g_path_buf, Data, Size);
    g_path_buf[Size] = '\0';

    /* Provide a valid, isolated output stream for fwrite. */
    out = tmpfile();
    if (out == NULL) {
        out = stdout;
    }

    (void)sub_403380(g_path_buf, out);

    if (out != stdout) {
        fclose(out);
    }
    return 0;
}
