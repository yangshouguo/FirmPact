/*
 * libFuzzer harness for reconstructed entry `fileRead` (0x443c98).
 *
 * Entry signature (reconstructed):
 *   int fileRead(char *file, void *buf, size_t a3);
 *
 * Taint source: `file`, the path argument, which flows directly into the
 * sink `open(file, 0)` (O_RDONLY). Vulnerability model: path_traversal /
 * arbitrary_file_access (filesystem_path_hook observation policy).
 *
 * Seed ABI: the testcase bytes are the attacker-controlled path string.
 * They are copied (bounded, NUL-terminated) into the caller's stack buffer
 * that is passed as `file`. The default construction value
 * "/tmp/uptime_cwmp.txt" is replayed first so structural pointers stay
 * valid even for empty or short inputs.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Reconstructed entry -- defined in the core source (fileRead.c). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_4dd0a36f00b0/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int fileRead(char *file, void *buf, size_t a3);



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
    char file[24];  /* caller's `dest` stack buffer (entry_state_init argument) */
    char buf[32];   /* caller's `buf` stack buffer */

    /* Replay caller construction statement: strcpy(dest, "/tmp/uptime_cwmp.txt"). */
    strcpy(file, "/tmp/uptime_cwmp.txt");

    /* Fuzz the tainted path argument (argv_path / file_or_stdin channel). */
    {
        size_t n = Size;
        if (n > sizeof(file) - 1)
            n = sizeof(file) - 1;
        if (n > 0)
            memcpy(file, Data, n);
        file[n] = '\0';
    }

    /* fileRead(file, buf, 0x1E) as called by secclock (0x443d48). */
    fileRead(file, buf, 30u);

    return 0;
}
