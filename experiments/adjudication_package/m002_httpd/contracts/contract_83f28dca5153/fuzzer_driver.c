/*
 * libFuzzer driver for contract_83f28dca5153
 * entry_function : sub_41E89C (0x41e89c)
 * entry_binding  : bytes  ->  sub_41E89C(Data, Size)
 *
 * Fuzz-bytes framing: the raw testcase bytes are the attacker-controlled
 * format string. The entry formats them into a stack buffer (sprintf), and the
 * resulting string flows through sub_41E790 -> sub_41E65C -> xmldbc_get_wb
 * -> sub_41CA40 (AF_UNIX connect sink). The runner deterministically rewrites
 * the connect/printf callsites in recon.c to the shared firmfuzz sink hooks,
 * so the destination path is observed and real network effects are blocked.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Explicit entry prototype; the definition is linked from recon.c. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_83f28dca5153/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41E89C(char *format, int a2);

/* ------------------------------------------------------------------ */
/* Agent5-generated stdin byte-stream shim (stdin_input capability).  */
/* Implemented here per agent5_generated_apis. Bounded copies only; no
 * pointer is retained past the current testcase.                      */
/* ------------------------------------------------------------------ */

#define FIRMFUZZ_STDIN_MAX (1u << 16)

static unsigned char g_stdin_buf[FIRMFUZZ_STDIN_MAX];
static size_t g_stdin_len;
static size_t g_stdin_pos;

void set_input(const unsigned char *data, size_t size)
{
    if (size > FIRMFUZZ_STDIN_MAX)
        size = FIRMFUZZ_STDIN_MAX;
    if (size != 0 && data != NULL)
        memcpy(g_stdin_buf, data, size);
    g_stdin_len = size;
    g_stdin_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    size_t avail;

    if (g_stdin_len >= FIRMFUZZ_STDIN_MAX)
        return;
    avail = FIRMFUZZ_STDIN_MAX - g_stdin_len;
    if (size > avail)
        size = avail;
    if (size != 0 && data != NULL)
        memcpy(g_stdin_buf + g_stdin_len, data, size);
    g_stdin_len += size;
}

/* ------------------------------------------------------------------ */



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
    char *fmt;

    /* Prime the stdin shim with the current testcase (implement_and_call). */
    set_input(Data, Size);

    /* NUL-terminate the raw bytes so the entry's sprintf format argument is
     * bounded while the fuzz bytes still fully control the format string.
     * Size is forwarded as the variadic int argument (a2). */
    fmt = (char *)malloc(Size + 1);
    if (fmt == NULL)
        return 0;
    if (Size != 0)
        memcpy(fmt, Data, Size);
    fmt[Size] = '\0';

    sub_41E89C(fmt, (int)Size);

    free(fmt);
    return 0;
}
