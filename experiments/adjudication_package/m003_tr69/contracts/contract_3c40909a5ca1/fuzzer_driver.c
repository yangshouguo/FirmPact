/*
 * libFuzzer harness driver for reconstructed entry sub_479AA0 (0x479AA0).
 * contract: contract_3c40909a5ca1
 *
 * Entry prototype (matches the reconstructed definition):
 *   int sub_479AA0(char **a1, uint32_t *a2, int a3);
 *
 * a1/a2 are out-parameters published by getTheValue. The decompiler typed the
 * third argument as `int`; semantically it is a caller-context pointer (the
 * reconstruction dereferences *(uint32_t *)(a3 + 44)).
 *
 * Sink: system (runner rewrites to sink_hook_system); fopen is rewritten to
 * sink_hook_fopen. This driver only frames testcase bytes: it stores them as
 * the stdin shim input and writes them as the worker-RW runtime override for
 * /var/memorystatus so the reconstructed fopen()/fgets()/sscanf() path
 * consumes attacker-controlled bytes. It performs no host sink execution and
 * emits no fixed sink observations.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/mman.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_3c40909a5ca1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef MAP_32BIT
#define MAP_32BIT 0x40
#endif

/* Entry under test (reconstructed firmware). */
int sub_479AA0(char **a1, uint32_t *a2, int a3);

/* ------------------------------------------------------------------ */
/* Agent5-generated stdin shim (contract: stdin_input capability).     */
/* ------------------------------------------------------------------ */

/* Current testcase view of stdin. Not retained past the testcase return. */
static const unsigned char *g_stdin_buf;
static size_t g_stdin_size;
static size_t g_stdin_pos;

void set_input(const unsigned char *data, size_t size)
{
    g_stdin_buf = data;
    g_stdin_size = size;
    g_stdin_pos  = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    /* Replace the current stdin view with the given bounded bytes. */
    g_stdin_buf = data;
    g_stdin_size = size;
    g_stdin_pos  = 0;
}

/* ------------------------------------------------------------------ */
/* Filesystem sandbox helpers (worker-RW runtime override).            */
/* ------------------------------------------------------------------ */

static const char *fz_default_rw_root =
    "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/"
    "contracts/contract_3c40909a5ca1/fs_workers";

static void fz_mkdirs(char *path)
{
    char *p;
    for (p = path + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(path, 0755);
            *p = '/';
        }
    }
    (void)mkdir(path, 0755);
}

/* Write the testcase bytes as the worker-RW /var/memorystatus override.
 * Writes resolve only under the worker RW root (FIRMFUZZ_FS_RW_BASE or the
 * default fs_workers root), keyed by FIRMFUZZ_WORKER_ID or getpid(). */
static void fz_write_memorystatus(const unsigned char *data, size_t size)
{
    const char *rw  = getenv("FIRMFUZZ_FS_RW_BASE");
    const char *wid = getenv("FIRMFUZZ_WORKER_ID");
    char path[1024];
    int n;

    if (!rw || !*rw)
        rw = fz_default_rw_root;

    if (wid && *wid)
        n = snprintf(path, sizeof(path), "%s/%s/var/memorystatus", rw, wid);
    else
        n = snprintf(path, sizeof(path), "%s/%ld/var/memorystatus", rw,
                     (long)getpid());

    if (n < 0 || (size_t)n >= sizeof(path))
        return;

    {
        char dir[1024];
        char *slash;
        snprintf(dir, sizeof(dir), "%s", path);
        slash = strrchr(dir, '/');
        if (slash) {
            *slash = '\0';
            fz_mkdirs(dir);
        }
    }

    {
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0)
            return;
        if (size) {
            const unsigned char *p = data;
            size_t left = size;
            while (left) {
                ssize_t w = write(fd, p, left);
                if (w < 0) {
                    if (errno == EINTR)
                        continue;
                    break;
                }
                p    += (size_t)w;
                left -= (size_t)w;
            }
        }
        (void)close(fd);
    }
}

/* ------------------------------------------------------------------ */
/* libFuzzer entry point.                                              */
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
    char *out_str = NULL;
    uint32_t out_field = 0;
    void *ctx;
    int a3_arg;
    uintptr_t ctx_addr;
    int rc;

    set_input(Data, Size);
    push_stdin(Data, Size);

    /* Feed testcase bytes as the runtime /var/memorystatus override. */
    fz_write_memorystatus(Data, Size);

    /* The entry's third argument is a caller-context pointer typed as `int`
     * by the decompiler. Allocate it in the low 2 GiB (MAP_32BIT) so the
     * 32-bit ABI slot round-trips the address without truncation. */
    ctx = mmap(NULL, 64, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (ctx == MAP_FAILED)
        ctx = NULL;
    if (ctx)
        memset(ctx, 0, 64);

    ctx_addr = (uintptr_t)ctx;      /* pointer-width integer, lossless */
    a3_arg   = ctx_addr;            /* MAP_32BIT keeps value < 2 GiB */

    rc = sub_479AA0(&out_str, &out_field, a3_arg);
    (void)rc;

    if (out_str)
        free(out_str);              /* allocated via os_malloc -> malloc */

    if (ctx)
        (void)munmap(ctx, 64);

    /* Do not retain testcase pointers past return. */
    g_stdin_buf  = NULL;
    g_stdin_size = 0;
    g_stdin_pos  = 0;

    return 0;
}
