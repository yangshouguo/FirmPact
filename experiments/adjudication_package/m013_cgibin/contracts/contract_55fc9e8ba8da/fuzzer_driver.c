/*
 * libFuzzer driver for reconstructed entry login_antihacker (m013_cgibin).
 *
 * Entry binding (runtime_api_contract.json):
 *   style     : single_integer
 *   prototype : int login_antihacker(int a1);
 *   invocation: login_antihacker(0);
 *
 * Testcase framing (harness_seed_abi):
 *   bytes[0..3] -> int32 argument a1 (host-endian memcpy)
 *   bytes[4..]  -> ignored (single_integer entry consumes exactly one int)
 *
 * The reconstructed source-to-sink path is
 *   login_antihacker -> get_sess_cfg -> xs_fopen -> fopen("/var/session/sesscfg", "r")
 * Sink call sites (fopen/connect) are rewritten by the runner to the firmfuzz
 * sink-hook runtime; this driver only frames the fuzz bytes and invokes the
 * entry. Filesystem sandboxing, path remapping and per-testcase reset are
 * runner-injected per firmware_state_model.json.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Reconstructed entry at 0x40a418. Body is linked from reconstruction.c. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_55fc9e8ba8da/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int login_antihacker(int a1);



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
    int a1 = 0;

    if (size >= sizeof(a1)) {
        memcpy(&a1, data, sizeof(a1));
    } else if (size > 0) {
        /* Fold fewer-than-4 bytes into the integer (big-endian fold) so
         * short inputs still produce a well-defined argument. */
        int folded = 0;
        size_t i;
        for (i = 0; i < size; ++i) {
            folded = (folded << 8) | (int)data[i];
        }
        a1 = folded;
    }

    (void)login_antihacker(a1);
    return 0;
}
