/*
 * LLVMFuzzerTestOneInput driver for contract_227c1398c9d8.
 *
 * Entry        : sub_4130A4 (0x4130a4)
 * Sink         : popen  (command injection)
 *
 * The reconstructed entry builds four "xmldbc -g /portal/entry:<id>/..." shell
 * command strings and passes each one to popen().  The first argument a1 (the
 * portal entry id) is the attacker-controlled path: it is copied verbatim into
 * every popen command, so the harness frames the testcase bytes as the
 * argv-delivered entry id while keeping a2..a5 as valid writable output
 * buffers.  The runner deterministically rewrites popen/system callsites in the
 * core source to sink-hook stubs that record the command argument and block
 * host execution; this driver only needs to make the entry reachable with
 * fuzz-controlled bytes in a1.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Reconstructed entry definition (defined in the core source TU). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_227c1398c9d8/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4130A4(const char *a1, char *a2, char *a3, char *a4, char *a5);

/* -------------------------------------------------------------------------
 * agent5_generated stdin shim (stdin_input capability).
 *   set_input  : register the current testcase buffer, reset the read cursor.
 *   push_stdin : bounded copy of additional stdin bytes.
 * The reconstructed entry consumes popen() streams rather than stdin, but the
 * shim is provided per the runtime API contract.  No pointer to testcase
 * storage is retained after the call returns.
 * ------------------------------------------------------------------------- */
static const unsigned char *g_stdin_buf = NULL;
static size_t g_stdin_len = 0;
static size_t g_stdin_cursor = 0;

static unsigned char g_pushed_buf[4096];
static size_t g_pushed_len = 0;

void set_input(const unsigned char *data, size_t size)
{
    g_stdin_buf = data;
    g_stdin_len = size;
    g_stdin_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    if (size > sizeof(g_pushed_buf))
        size = sizeof(g_pushed_buf);
    if (size && data != NULL)
        memcpy(g_pushed_buf, data, size);
    g_pushed_len = size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    set_input(data, size);

    /* Output buffers sized to the reconstructed caller's v9/v10/v11/v12
     * stack slots (>= 100 bytes each); zeroed so any early return leaves
     * valid NUL-terminated storage. */
    char name[128];
    char category[128];
    char folders[128];
    char directory[128];

    memset(name, 0, sizeof(name));
    memset(category, 0, sizeof(category));
    memset(folders, 0, sizeof(folders));
    memset(directory, 0, sizeof(directory));

    /* argc/argv-style framing: testcase bytes form argv[1], the portal entry
     * id that reaches the popen sink.  Bounded to 63 bytes so the entry's own
     * 100-byte command buffer ("xmldbc -g /portal/entry:<id>/<field>") stays
     * intact and the sink remains reachable for metacharacter payloads. */
    char argv0[] = "sub_4130A4";
    char argv1[64];
    char *argv[3];
    int argc = 2;
    size_t n = size;
    if (n > sizeof(argv1) - 1)
        n = sizeof(argv1) - 1;
    if (n)
        memcpy(argv1, data, n);
    argv1[n] = '\0';

    argv[0] = argv0;
    argv[1] = argv1;
    argv[2] = NULL;

    (void)argc;
    (void)argv;

    sub_4130A4(argv[1], name, category, folders, directory);

    /* Do not retain the testcase buffer past the call. */
    g_stdin_buf = NULL;
    g_stdin_len = 0;
    g_stdin_cursor = 0;

    return 0;
}
