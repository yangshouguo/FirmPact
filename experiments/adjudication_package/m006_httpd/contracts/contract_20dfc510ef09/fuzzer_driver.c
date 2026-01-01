/*
 * LLVMFuzzerTestOneInput driver for proc_gen_fmt (contract_20dfc510ef09).
 *
 * The reconstructed caller read_gatewayaddr() opens "/proc/net/route" with
 * fopen(..., "r") and hands the resulting FILE* to proc_gen_fmt(); the entry
 * then consumes that stream through fgets(dest, 511, a3) and parses the
 * line into fields.
 *
 * For fuzzing, the testcase bytes stand in for the file contents and are
 * delivered through an in-memory stream so every byte can reach the field
 * parser (strcat/strcmp/strpbrk) and the downstream fprintf sink.
 *
 * Seed ABI: raw testcase bytes == file-stream content consumed by fgets.
 * No environment-block framing is used.
 */

#define _GNU_SOURCE 1

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Explicit prototype for the reconstructed entry. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_20dfc510ef09/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
char *proc_gen_fmt(const char *a1, int a2, FILE *a3, const char *a4, ...);

/* ------------------------------------------------------------------ */
/* agent5_generated stdin shim                                         */
/*                                                                     */
/* set_input: store the current testcase buffer.  The implementation    */
/* must not retain pointers after the testcase returns; the static      */
/* slots below are only used within LLVMFuzzerTestOneInput.             */
/* ------------------------------------------------------------------ */

static const unsigned char *g_testcase_data;
static size_t g_testcase_size;

void set_input(const unsigned char *data, size_t size)
{
    g_testcase_data = data;
    g_testcase_size = size;
}

#define FIRMFUZZ_STDIN_CAP (1u << 16)

static unsigned char g_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t g_stdin_len;

void push_stdin(const unsigned char *data, size_t size)
{
    if (size > FIRMFUZZ_STDIN_CAP)
        size = FIRMFUZZ_STDIN_CAP;
    if (size != 0)
        memcpy(g_stdin_buf, data, size);
    g_stdin_len = size;
}

/* ------------------------------------------------------------------ */
/* Testcase entry                                                      */
/* ------------------------------------------------------------------ */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    FILE *stream;
    char *writable;
    char *result;

    set_input(data, size);
    push_stdin(data, size);

    if (size == 0)
        return 0;

    /*
     * fmemopen() expects a writable buffer; make a private copy so the
     * const testcase pointer is never written through by the stream.
     */
    writable = (char *)malloc(size);
    if (writable == NULL)
        return 0;
    memcpy(writable, data, size);

    stream = fmemopen(writable, size, "r");
    if (stream == NULL) {
        free(writable);
        return 0;
    }

    /*
     * Mirror the reconstructed caller: a1 is the source path label, a2 = 0
     * keeps the fprintf warning path reachable, a3 is the fuzzed stream,
     * a4 is the field to locate, followed by a NULL-terminated vararg list
     * of format specifiers.
     */
    result = proc_gen_fmt("proc/net/route", 0, stream, "Gateway", "%s", NULL);
    free(result);

    fclose(stream);
    free(writable);

    return 0;
}
