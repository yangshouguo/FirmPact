#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * Explicit prototype matching the Agent5 reconstruction.
 *
 *   sub_41FD64 -> sub_41FC08 -> sub_41E574 / xmldbc_set -> sub_41CBDC
 *              -> sub_41CB38 (send sink)
 *
 * sub_41FD64 renders its caller-supplied printf-style format string into a
 * 256-byte stack buffer and forwards the result (with a node id) toward the
 * xmldb "Set" dispatcher.  The attacker-controlled surface is the format
 * string itself plus the variadic value used when expanding it.
 *
 * Testcase framing (bytes style, explicit and deterministic):
 *   - the whole testcase is used as the format string (bounded, NUL-terminated
 *     copy so sprintf never reads past the fuzz buffer);
 *   - the variadic value (a3) is the first up-to-4 bytes, little-endian;
 *   - a2 (node id) carries the bounded input length.
 * All three arguments stay attacker-controlled without any unbounded read of
 * the input buffer, and no driver buffer is ever overflowed.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_58488b2ece06/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41FD64(char *format, int a2, int a3);

/* Matches memset(s, 0, 0x100) inside the reconstructed sub_41FD64. */
#define ENTRY_FMT_CAP 256u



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
    char fmt[ENTRY_FMT_CAP + 1u];
    int a3 = 0;
    size_t n;
    size_t i;

    if (Size == 0u)
        return 0;

    /* Bounded NUL-terminated copy of the testcase bytes as the format string. */
    n = (Size < ENTRY_FMT_CAP) ? Size : ENTRY_FMT_CAP;
    memcpy(fmt, Data, n);
    fmt[n] = '\0';

    /* Derive the variadic value deterministically from up to 4 prefix bytes. */
    for (i = 0u; i < n && i < sizeof(a3); ++i)
        ((unsigned char *)&a3)[i] = Data[i];

    /* a2 (node id) is the bounded input length; all values fit the int width. */
    sub_41FD64(fmt, (int)n, a3);

    return 0;
}
