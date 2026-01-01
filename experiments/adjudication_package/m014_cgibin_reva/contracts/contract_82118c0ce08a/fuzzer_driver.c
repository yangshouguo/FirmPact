/*
 * libFuzzer harness for sub_403400 (contract_82118c0ce08a).
 *
 * Entry: int sub_403400(const char *a1, FILE *a2)
 *   a1 -> open(a1, O_RDONLY)   (path traversal / arbitrary file access sink)
 *   a2 -> FILE* receiving the streamed file contents.
 *
 * Fuzz framing (simple, explicit):
 *   - The testcase bytes are copied (bounded) into a NUL-terminated stack
 *     buffer used as the path argument, so attacker-controlled bytes flow
 *     directly into the reconstructed open() sink.
 *   - The same bytes are seeded into the agent5 stdin shim via set_input().
 *   - The output FILE* is an in-memory fmemopen stream (tmpfile fallback) so
 *     no host stdout or disk writes occur from the harness itself.
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_82118c0ce08a/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_403400(const char *a1, FILE *a2);

/* ---- Agent5-generated stdin shim ------------------------------------ */

static const unsigned char *g_stdin_data;
static size_t g_stdin_size;
static size_t g_stdin_pos;

void set_input(const unsigned char *data, size_t size)
{
    g_stdin_data = data;
    g_stdin_size = size;
    g_stdin_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    g_stdin_data = data;
    g_stdin_size = size;
    g_stdin_pos = 0;
}

/* ---------------------------------------------------------------------- */

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char path[4096];
    size_t n = Size;

    /* Bounded copy into a NUL-terminated path buffer. */
    if (n >= sizeof(path))
        n = sizeof(path) - 1;
    if (n != 0)
        memcpy(path, Data, n);
    path[n] = '\0';

    /* Seed the stdin shim with the same testcase bytes for correlation. */
    set_input(Data, Size);

    /* In-memory output stream; fall back to tmpfile() if fmemopen fails. */
    char outbuf[8192];
    FILE *out = fmemopen(outbuf, sizeof(outbuf), "wb");
    if (out == NULL)
        out = tmpfile();
    if (out == NULL)
    {
        set_input(NULL, 0);
        return 0;
    }

    (void)sub_403400(path, out);

    fclose(out);

    /* Do not retain testcase pointers past return. */
    set_input(NULL, 0);
    return 0;
}
