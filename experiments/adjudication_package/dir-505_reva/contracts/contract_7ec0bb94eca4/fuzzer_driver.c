/*
 * libFuzzer harness driver for reconstructed entry function: hnap_auth_check
 *
 * Entry signature (reconstructed):
 *   bool hnap_auth_check(char *a1);
 *
 * Caller context (0x415448, http_request_parse):
 *   The upstream caller allocates a 0x200-byte buffer, zeroes it, and copies
 *   the "Authorization" HTTP header value into it, then passes that buffer to
 *   hnap_auth_check() as `a1`.
 *
 * Sink chain:
 *   "Authorization: Basic <b64>" header value (a1)
 *     -> b64_decode() into a 500-byte scratch buffer (v12[504])
 *     -> strtok(v12, ":") splits decoded "user:pass"
 *     -> strcpy(s[100], decoded_username)      <-- memory_corruption sink
 *
 * Fuzzing model / seed ABI:
 *   Testcase bytes are the attacker-controlled "Authorization" header value.
 *   They are copied verbatim into a 0x200-byte NUL-terminated buffer and
 *   passed to the entry exactly as the caller would. No transformation is
 *   applied, so a seed/testcase should itself begin with the literal
 *   "Basic " prefix followed by base64 (e.g. "Basic dXNlcjpwYXNzd29yZA==").
 *
 * Environment / stdin / socket inputs:
 *   This entry consumes none of them. The firmware-state-model
 *   environment_variables, stdin, and socket_shim input channels belong to
 *   the upstream HTTP request parser (http_request_parse), which is outside
 *   the source-to-sink path for this contract and is provided only as a
 *   linkable stub. The entry's sole attacker-controlled input is the scalar
 *   pointer argument `a1`.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-505_reva/contracts/contract_7ec0bb94eca4/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
bool hnap_auth_check(char *a1);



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
    firmfuzz_env_reset_case();
    char dest[0x200];
    size_t n;

    /*
     * Replay the caller's buffer construction
     * (entry_state_init.construction_statements):
     *   dest = v184;                     // 0x200-byte stack buffer
     *   memset(dest, 0, 0x200);          // zero it
     *   strcpy(dest, v121);              // copy the header value in
     */
    memset(dest, 0, sizeof(dest));

    n = Size;
    if (n > sizeof(dest) - 1)
        n = sizeof(dest) - 1;
    memcpy(dest, Data, n);
    dest[n] = '\0';

    hnap_auth_check(dest);

    return 0;
}
