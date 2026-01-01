/* FirmFuzz libFuzzer driver for entry sub_408110 (contract_b4b79e7a383b).
 *
 * Entry signature (reconstructed): int sub_408110(char *a1);
 *   a1 = firmware "-i <path>" optarg (attacker-controlled filesystem path).
 *   The path propagates into fopen(a1, "r+") and, when the SEAMA meta
 *   contains "dev=...", into fopen(string, "w+").
 *
 * Fuzzed input: the testcase bytes are used as the attacker-controlled
 * filesystem path handed to the entry. Sink observation and filesystem
 * sandboxing for fopen/printf are injected by the runner's deterministic
 * hook enforcement (fopen -> sink_hook_fopen, printf -> sink_hook_printf);
 * this driver performs no host sink execution of its own and adds no fixed
 * sink observations.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry definition lives in the core source; declare it. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_b4b79e7a383b/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_408110(char *a1);

/* ------------------------------------------------------------------ */
/* agent5_generated stdin shims (implement_and_call).                  */
/* This entry takes its path as an argument rather than reading stdin, */
/* so the shims store/forward the testcase buffer for the runner's     */
/* deterministic stdin-rewrite pass without being consumed here.       */
/* ------------------------------------------------------------------ */
static const unsigned char *firmfuzz_stdin_buf;
static size_t firmfuzz_stdin_len;
static size_t firmfuzz_stdin_pos;

void set_input(const unsigned char *data, size_t size)
{
    firmfuzz_stdin_buf = data;
    firmfuzz_stdin_len = size;
    firmfuzz_stdin_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    /* No reconstructed stdin consumer exists in this entry; satisfy the
     * contract's bounded-copy contract with a no-op. */
    (void)data;
    (void)size;
}

#define FIRMFUZZ_MAX_PATH 4096u

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *filename;
    size_t len;
    size_t i;

    if (Size == 0)
        return 0;

    /* Register the current testcase with the stdin shim. */
    set_input(Data, Size);

    /* Build a bounded, NUL-terminated path from the testcase bytes.
     * An embedded NUL byte truncates the path exactly as a C string
     * would, so scan for the first NUL inside the bounded region. */
    len = Size;
    if (len > FIRMFUZZ_MAX_PATH)
        len = FIRMFUZZ_MAX_PATH;

    for (i = 0; i < len; i++) {
        if (Data[i] == '\0')
            break;
    }

    filename = (char *)malloc(i + 1u);
    if (!filename)
        return 0;

    memcpy(filename, Data, i);
    filename[i] = '\0';

    (void)sub_408110(filename);

    free(filename);

    /* Do not retain the testcase buffer after the testcase returns. */
    set_input(NULL, 0);

    return 0;
}
