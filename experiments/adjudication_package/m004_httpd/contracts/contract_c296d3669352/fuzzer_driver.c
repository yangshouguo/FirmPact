/*
 * libFuzzer driver for reconstructed entry: sub_40BB50 (0x40bb50)
 *
 * Entry signature (reconstructed from MIPS disassembly):
 *   int sub_40BB50(char *format, ...)
 *
 * Sink chain (vulnerability model: information_leak):
 *   vsnprintf(s, 0x1000, format, arg) -> fopen("/dev/console", "w") -> fwrite -> fclose
 *
 * The format string is the external input. Passing attacker-controlled bytes
 * directly as `format` exercises the format-string information-leak sink chain:
 *   - format specifiers such as %s/%x/%p read beyond the variadic argument area
 *     (stack contents) and are rendered into `s`;
 *   - `s` is then written to the observable output sink (fwrite -> /dev/console).
 *
 * The runner injects the sink-observation hook runtime (fopen is rewritten to
 * sink_hook_fopen and fwrite is observed as an output sink) and the filesystem
 * sandbox remapping /dev/console. This driver only needs to keep the sink
 * reachable with attacker-controlled data; it must not implement sink hooks or
 * call runner-injected APIs directly.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition (core source
 * sub_40BB50.c supplies the implementation). */
int sub_40BB50(char *format, ...);

/* The target renders into a 0x1000-byte buffer; longer format strings cannot
 * meaningfully expand further, so cap the input copy to bound allocation. */
#define SUB_40BB50_FMT_MAX 4096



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
    char fmt[SUB_40BB50_FMT_MAX + 1];

    if (Size == 0)
        return 0;

    if (Size > SUB_40BB50_FMT_MAX)
        Size = SUB_40BB50_FMT_MAX;

    /* NUL-terminate so vsnprintf stops within the bounded copy. */
    memcpy(fmt, Data, Size);
    fmt[Size] = '\0';

    sub_40BB50(fmt);

    return 0;
}
