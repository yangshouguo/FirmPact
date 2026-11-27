/*
 * LibFuzzer driver for reconstructed entry sub_4A4908 (contract_030bbfd864b4).
 *
 * The reconstructed entry takes an attacker-controlled interface name `a1`
 * and flows it verbatim into sprintf(v6, "%s:", a1) on a 32-byte stack
 * buffer; the result is then used as the strstr() needle when scanning
 * /proc/net/dev output. The same function also reaches an execution sink
 * (system); the deterministic runner post-pass rewrites system/fopen/unlink
 * callsites to the firmfuzz sink hook runtime, so this driver must not
 * execute or observe those sinks itself.
 *
 * This driver builds `a1` from the fuzz bytes (modeling the "Info_Igmp"
 * config value that caller sub_4A5350 would have returned via tcapi_get)
 * and passes it to the entry. set_input()/push_stdin() are implemented per
 * the agent5 stdin shim contract; set_input() is fed with the current
 * testcase buffer.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* Reconstructed entry prototype (matches the reconstructed definition). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_030bbfd864b4/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4A4908(const char *a1);

/* ---- agent5_generated stdin shims (implement_and_call) ------------------ */

#define FIRMFUZZ_STDIN_CAP (64u * 1024u)

static unsigned char firmfuzz_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t firmfuzz_stdin_len = 0;

void set_input(const unsigned char *data, size_t size)
{
    size_t n = (size < sizeof(firmfuzz_stdin_buf)) ? size : sizeof(firmfuzz_stdin_buf);
    if (n != 0 && data != NULL) {
        memcpy(firmfuzz_stdin_buf, data, n);
    }
    firmfuzz_stdin_len = n;
}

void push_stdin(const unsigned char *data, size_t size)
{
    size_t room = sizeof(firmfuzz_stdin_buf) - firmfuzz_stdin_len;
    size_t n = (size < room) ? size : room;
    if (n != 0 && data != NULL) {
        memcpy(firmfuzz_stdin_buf + firmfuzz_stdin_len, data, n);
        firmfuzz_stdin_len += n;
    }
}

/* ---- libFuzzer entry ---------------------------------------------------- */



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
    /* Feed the stdin shim for any reconstructed stdin consumers. */
    set_input(Data, Size);

    /*
     * sub_4A5350 allocates a 32-byte stack buffer for the interface name,
     * memsets it to zero and fills it from the "Info_Igmp" config. We model
     * the attacker-controlled config value with the fuzz bytes and pass the
     * resulting NUL-terminated string to sub_4A4908. A generous buffer lets
     * long strings exercise the sprintf("%s:") overflow on the 32-byte v6.
     */
    char a1[1024];
    memset(a1, 0, sizeof(a1));
    if (Size != 0) {
        size_t n = (Size < sizeof(a1) - 1) ? Size : (sizeof(a1) - 1);
        memcpy(a1, Data, n);
        a1[n] = '\0';
    }

    (void)sub_4A4908(a1);

    return 0;
}
