/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry sub_426478.
 *
 * Contract: contract_5e12972c13a1
 * Entry   : char *sub_426478(unsigned int a1, const char *a2)
 * Sink    : system (effective, command_injection) / sprintf (original)
 *
 * The reconstructed body (phase_03/core_sources/sub_426478.c) is compiled
 * separately and linked with this driver; the runner performs deterministic
 * sink-callsite rewriting (fopen -> sink_hook_fopen, system -> sink_hook_system)
 * and injects the filesystem sandbox + sink report runtime. This driver does
 * not call system/popen/exec or fopen directly and does not emit fixed sink
 * observations.
 *
 * Harness seed ABI (explicit, byte-framed):
 *   Data[0]          -> a1 mode selector. Only {0,1,2,3} yield distinct
 *                       control flow in the reconstructed body
 *                       (0/other -> fclose+return 0, 1 -> TX packets,
 *                        2 -> RX packets, 3 -> dropped+overruns), so the
 *                       byte is normalized with & 3 to keep every branch
 *                       reachable.
 *   Data[1..Size-1]  -> a2 interface name (argv_path fuzz source), copied
 *                       into a NUL-terminated heap string. The caller's
 *                       default ("wan_eth" -> "eth0") is discoverable via
 *                       value profiling; any non-"eth2" value reaches the
 *                       execution sink because nvram wlan0_enable != "0".
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_5e12972c13a1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
char *sub_426478(unsigned int a1, const char *a2);

/* -------------------------------------------------------------------------
 * agent5_generated stdin shim (contract capability: stdin_input).
 * set_input stores the current testcase buffer and resets the read cursor;
 * push_stdin appends/replaces bytes with bounded copies only. Neither
 * retains pointers past the end of the testcase.
 * ---------------------------------------------------------------------- */
#define FIRMFUZZ_STDIN_CAP (1u << 16)

static unsigned char firmfuzz_stdin_storage[FIRMFUZZ_STDIN_CAP];
static const unsigned char *firmfuzz_stdin_buf;
static size_t firmfuzz_stdin_len;
static size_t firmfuzz_stdin_pos;

void set_input(const unsigned char *data, size_t size)
{
    firmfuzz_stdin_buf = data;
    firmfuzz_stdin_len = size;
    firmfuzz_stdin_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    if (size > FIRMFUZZ_STDIN_CAP)
        size = FIRMFUZZ_STDIN_CAP;
    memcpy(firmfuzz_stdin_storage, data, size);
    firmfuzz_stdin_buf = firmfuzz_stdin_storage;
    firmfuzz_stdin_len = size;
    firmfuzz_stdin_pos = 0;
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
    unsigned int a1;
    size_t name_len;
    char *a2;

    /* Seed the stdin shim with the whole testcase (stdin fuzz source). */
    set_input(Data, Size);

    /* a1: mode selector normalized to the four distinct control-flow cases. */
    a1 = Size ? ((unsigned int)Data[0] & 3u) : 0u;

    /* a2: NUL-terminated interface name from the remaining bytes. */
    name_len = Size > 1 ? Size - 1 : 0;
    a2 = (char *)malloc(name_len + 1);
    if (!a2)
    {
        set_input(NULL, 0);
        return 0;
    }
    if (name_len)
        memcpy(a2, Data + 1, name_len);
    a2[name_len] = '\0';

    (void)sub_426478(a1, a2);

    free(a2);

    /* Do not retain testcase pointers beyond this testcase. */
    set_input(NULL, 0);
    return 0;
}
