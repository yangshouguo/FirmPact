/*
 * LLVMFuzzerTestOneInput driver for entry sub_4131D4 (contract_677bbda78f4f).
 *
 * Entry signature (reconstructed): int sub_4131D4(const char *a1, char *a2,
 * char *a3, char *a4, char *a5). a1 is the caller-supplied "entry name" that
 * flows through sprintf() into popen() (command execution sink). a2..a5 are
 * caller output buffers (100-byte locals in the reconstructed caller).
 *
 * Seed ABI (kept explicit and simple):
 *   - The entire testcase buffer is bounded-copied and NUL-terminated into a1.
 *   - The same testcase buffer is registered with set_input() so runner-
 *     rewritten stdin consumers (fscanf/fgets on the popen FILE*) can read
 *     fuzz bytes through the stdin shim.
 *   - a2..a5 are zero-initialized 128-byte output buffers.
 *
 * The runner rewrites popen/system/execlp callsites in the core source to
 * sink hooks that record the command argument without executing host commands;
 * this driver only keeps the attacker-controlled argument reachable.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_677bbda78f4f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef __fastcall
#define __fastcall
#endif

/* Entry function; the definition lives in reconstruction.c. */
int __fastcall sub_4131D4(const char *a1, char *a2, char *a3, char *a4, char *a5);

/* ------------------------------------------------------------------ */
/* agent5_generated stdin shim (set_input / push_stdin)                */
/* ------------------------------------------------------------------ */

#define FIRMFUZZ_INPUT_MAX 4096U

static unsigned char firmfuzz_in_buf[FIRMFUZZ_INPUT_MAX];
static size_t firmfuzz_in_len;
static size_t firmfuzz_in_pos;

void set_input(const unsigned char *data, size_t size) {
    if (size > sizeof(firmfuzz_in_buf))
        size = sizeof(firmfuzz_in_buf);
    if (size && data)
        memcpy(firmfuzz_in_buf, data, size);
    firmfuzz_in_len = size;
    firmfuzz_in_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size) {
    /* Replace stdin bytes for reconstructed stdin consumers (bounded copy). */
    if (size > sizeof(firmfuzz_in_buf))
        size = sizeof(firmfuzz_in_buf);
    if (size && data)
        memcpy(firmfuzz_in_buf, data, size);
    firmfuzz_in_len = size;
    firmfuzz_in_pos = 0;
}

/* ------------------------------------------------------------------ */
/* Link-only stub for the out-of-slice firmware mount helper.          */
/* Declared extern in reconstruction.c and never called by sub_4131D4; */
/* weak so the runner's filesystem sandbox may provide a strong symbol.*/
/* ------------------------------------------------------------------ */
__attribute__((weak)) int mount(char *a1, char *a2, char *a3, char *a4) {
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    return -1;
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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char a1_buf[256];
    char a2[128];
    char a3[128];
    char a4[128];
    char a5[128];
    size_t n;

    set_input(Data, Size);

    /* a1: bounded, NUL-terminated copy of the testcase bytes. */
    n = Size;
    if (n >= sizeof(a1_buf))
        n = sizeof(a1_buf) - 1;
    if (n && Data)
        memcpy(a1_buf, Data, n);
    a1_buf[n] = '\0';

    /* a2..a5: caller output buffers, zeroed for deterministic behavior. */
    memset(a2, 0, sizeof(a2));
    memset(a3, 0, sizeof(a3));
    memset(a4, 0, sizeof(a4));
    memset(a5, 0, sizeof(a5));

    sub_4131D4(a1_buf, a2, a3, a4, a5);

    return 0;
}
