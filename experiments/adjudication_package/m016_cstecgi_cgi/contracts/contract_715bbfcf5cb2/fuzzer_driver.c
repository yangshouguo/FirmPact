/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry function f_read (0x4346c0).
 *
 * Entry signature (reconstructed, source of truth): int f_read(const char *a1, char *a2, int a3, int a4);
 *   a1 = source path (attacker-controlled; reaches the open(a1, 0) sink)
 *   a2 = destination buffer filled by read()
 *   a3 = lseek offset
 *   a4 = read length
 *
 * Sink: open (vulnerability classes: path_traversal / arbitrary_file_access).
 * The runner rewrites the reconstructed open()/stat() callsites in the core
 * sources to sink_hook_open/sink_hook_stat and remaps the modeled firmware
 * path through the worker-RW / shared-RO filesystem sandbox. This driver does
 * not implement any sink hook and must not execute host commands; it only
 * feeds the attacker-controlled path into f_read so the runtime hook can
 * record resolved paths and boundary crossings.
 *
 * Seed ABI (explicit, bounded; runner derives harness_seed_abi from this):
 *   [0..3]  LE uint32 -> a3 (lseek offset; interpreted as int32, may be negative)
 *   [4..7]  LE uint32 -> a4 (read length; clamped to [1, FZ_READ_BUF_SZ])
 *   [8..]   argv block: NUL-separated strings; argv[0] is used as the a1 path.
 *           Path bytes are copied into a bounded stack buffer with a guaranteed
 *           NUL terminator. A leading empty entry (zero-length string) ends the
 *           argv block. All Data-derived scans use memchr with an in-buffer NUL
 *           boundary; strlen/strchr/strstr are never applied to Data pointers.
 *
 * Environment: no environment variables are modeled for this entry and no
 * env-table helper is defined. This driver never calls setenv/unsetenv/putenv.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_715bbfcf5cb2/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int f_read(const char *a1, char *a2, int a3, int a4);

#define FZ_PATH_SZ     512
#define FZ_READ_BUF_SZ 512
#define FZ_MAX_ARGC    32

/* ---- Agent5-generated stdin shim (stdin_input capability) ----
 * The buffer is valid only during the current testcase; pointers are cleared
 * before LLVMFuzzerTestOneInput returns. */
static const unsigned char *fz_stdin_ptr;
static size_t fz_stdin_len;

void set_input(const unsigned char *data, size_t size)
{
    fz_stdin_ptr = data;
    fz_stdin_len = size;
}

void push_stdin(const unsigned char *data, size_t size)
{
    /* Replace the stdin stream using the provided bounded bytes. */
    fz_stdin_ptr = data;
    fz_stdin_len = size;
}

static uint32_t fz_le32(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)data, size);
    char path[FZ_PATH_SZ];
    char out[FZ_READ_BUF_SZ];
    const char *argv[FZ_MAX_ARGC];
    size_t arglen[FZ_MAX_ARGC];
    int argc = 0;
    int a3;
    int a4;
    size_t i;

    /* Establish the current testcase as the stdin stream. */
    set_input(data, size);

    if (size < 8)
    {
        fz_stdin_ptr = NULL;
        fz_stdin_len = 0;
        return 0;
    }

    a3 = (int)(int32_t)fz_le32(data);                    /* lseek offset */
    a4 = (int)(fz_le32(data + 4) % FZ_READ_BUF_SZ) + 1;  /* read length, 1..FZ_READ_BUF_SZ */

    memset(out, 0, sizeof(out));

    /* Parse argv block: NUL-separated strings starting at byte 8. */
    i = 8;
    while (i < size && argc < FZ_MAX_ARGC)
    {
        const uint8_t *nul = (const uint8_t *)memchr(data + i, 0, size - i);
        size_t len = nul ? (size_t)(nul - (data + i)) : (size - i);

        if (len == 0)
        {
            /* Empty entry: consume exactly one NUL and end the argv block. */
            i += 1;
            break;
        }

        arglen[argc] = len;
        argv[argc] = (const char *)(data + i);
        argc++;

        if (!nul)
        {
            i = size; /* unterminated trailing span consumed to end */
            break;
        }
        i += len + 1;
    }

    /* a1 path = argv[0] (empty when no argv entry), bounded + NUL-terminated. */
    if (argc > 0)
    {
        size_t plen = arglen[0];
        if (plen > FZ_PATH_SZ - 1)
            plen = FZ_PATH_SZ - 1;
        memcpy(path, argv[0], plen);
        path[plen] = '\0';
    }
    else
    {
        path[0] = '\0';
    }

    f_read(path, out, a3, a4);

    /* Do not retain pointers to the testcase buffer after return. */
    fz_stdin_ptr = NULL;
    fz_stdin_len = 0;
    return 0;
}
