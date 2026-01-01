/*
 * libFuzzer harness driver for reconstructed entry: getWpsInfo
 * Contract: contract_e15ffe5f46e5
 * Vulnerability model: command_injection (sink: system)
 *
 * Seed ABI (explicit framing):
 *   Data is a sequence of NUL-terminated argument strings.
 *     argv[0] -> a1 : command string interpolated into the shell command
 *                    built by getWpsInfo(); primary command-injection sink
 *                    argument.
 *     argv[1] -> a2 : search key consumed by strlen()/strstr() in the
 *                    /tmp/wpsInfo scan loop.
 *   Trailing bytes beyond argv[1] are ignored by this driver.
 *   If no argv[0]/argv[1] is present, the reconstructed caller defaults
 *   ("get_wps_dyn_info", "DeviceName = ") are used, preserving the
 *   link-only path semantics.
 *
 * a3 is a valid writable stack buffer and a4 mirrors the caller's size (33).
 *
 * The runner rewrites system/fopen/unlink call sites in the reconstructed
 * source to sink hooks. This driver executes no host command, performs no
 * filesystem sandbox remapping of its own, and defines no sink hooks.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define FIRMFUZZ_MAX_ARGS  8
#define FIRMFUZZ_ARG_MAX   64
#define FIRMFUZZ_STDIN_CAP 4096

/* Reconstructed entry (link target). Signature preserved verbatim. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_e15ffe5f46e5/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int getWpsInfo(const char *a1, const char *a2, char *a3, int a4);

/* ---------------------------------------------------------------------------
 * Agent5-generated stdin byte-stream shim (contract: implement_and_call).
 * Bounded copies only; no testcase pointers are retained after return.
 * ------------------------------------------------------------------------- */
static unsigned char g_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t g_stdin_len = 0;
static size_t g_stdin_pos = 0;

void set_input(const unsigned char *data, size_t size)
{
    /* Store the current testcase bytes and reset the read cursor. */
    g_stdin_pos = 0;
    g_stdin_len = 0;
    push_stdin(data, size);
}

void push_stdin(const unsigned char *data, size_t size)
{
    size_t room;

    if (data == NULL || size == 0)
        return;
    room = sizeof(g_stdin_buf) - g_stdin_len;
    if (size > room)
        size = room;
    if (size == 0)
        return;
    memcpy(g_stdin_buf + g_stdin_len, data, size);
    g_stdin_len += size;
}

/*
 * Bounded NUL-delimited argv parser. Every scan is bounded by
 * memchr(start, '\0', Size - off); no strlen/strchr/strstr is ever called on
 * an unbounded testcase pointer.
 */
static int firmfuzz_build_argv(const uint8_t *data, size_t size,
                               char **argv, int max_args)
{
    size_t off = 0;
    int n = 0;

    while (off < size && n < max_args) {
        const uint8_t *start = data + off;
        size_t remain = size - off;
        const uint8_t *nul = (const uint8_t *)memchr(start, '\0', remain);
        size_t len = nul ? (size_t)(nul - start) : remain;

        if (len > FIRMFUZZ_ARG_MAX - 1)
            len = FIRMFUZZ_ARG_MAX - 1;

        argv[n] = (char *)malloc(len + 1);
        if (argv[n] == NULL)
            return n;
        memcpy(argv[n], start, len);
        argv[n][len] = '\0';
        n++;

        if (nul == NULL)
            break;               /* no terminator: consumed to end of input */
        off += len + 1;          /* advance past this arg and its NUL */
    }
    return n;
}



#ifndef FIRMFUZZ_FS_SANDBOX_HELPER
#define FIRMFUZZ_FS_SANDBOX_HELPER
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *firmfuzz_fs_worker_id(void) {
    const char *worker = getenv("FIRMFUZZ_WORKER_ID");
    static char fallback_worker[32];
    if (worker && worker[0])
        return worker;
    snprintf(fallback_worker, sizeof(fallback_worker), "%ld", (long)getpid());
    return fallback_worker;
}

static const char *firmfuzz_fs_rw_base(void) {
    const char *base = getenv("FIRMFUZZ_FS_RW_BASE");
    return (base && base[0]) ? base : "fs_workers";
}

static const char *firmfuzz_fs_ro_base(void) {
    const char *base = getenv("FIRMFUZZ_FS_RO_BASE");
    return (base && base[0]) ? base : "fs_ro";
}

static int fs_mode_is_write(const char *mode) {
    return mode && (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+'));
}

static const char *firmfuzz_fs_map_path(const char *firmware_path,
                                        const char *mode,
                                        char *mapped,
                                        size_t mapped_size) {
    const char *write_base = firmfuzz_fs_rw_base();
    const char *read_base = firmfuzz_fs_ro_base();
    const char *base = fs_mode_is_write(mode) ? write_base : read_base;
    const char *path = firmware_path ? firmware_path : "";
    snprintf(mapped, mapped_size, "%s%s%s",
             base,
             (path[0] == '/') ? "" : "/",
             path);
    return mapped;
}

static void firmfuzz_fs_init_sandbox(void) {
    char mapped[4096];
    (void)firmfuzz_fs_worker_id();
    (void)firmfuzz_fs_map_path("/__firmfuzz_probe__", "r", mapped, sizeof(mapped));
    (void)firmfuzz_fs_map_path("/__firmfuzz_probe__", "w", mapped, sizeof(mapped));
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *argv[FIRMFUZZ_MAX_ARGS];
    char outbuf[64];
    const char *a1;
    const char *a2;
    int argc;
    int i;

    memset(argv, 0, sizeof(argv));

    /* Deliver the testcase as stdin-like bytes (contract capability). */
    set_input(Data, Size);

    argc = firmfuzz_build_argv(Data, Size, argv, FIRMFUZZ_MAX_ARGS);

    a1 = (argc > 0) ? argv[0] : "get_wps_dyn_info";
    a2 = (argc > 1) ? argv[1] : "DeviceName = ";

    memset(outbuf, 0, sizeof(outbuf));

    /* a3: writable output buffer; a4: caller's size (33). */
    getWpsInfo(a1, a2, outbuf, 33);

    for (i = 0; i < argc; i++)
        free(argv[i]);

    /* Do not retain pointers into the testcase buffer after return. */
    g_stdin_len = 0;
    g_stdin_pos = 0;
    return 0;
}
