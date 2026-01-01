/*
 * libFuzzer harness driver for reconstructed entry sub_40EE28.
 *
 * Entry style (runtime_api_contract.entry_binding):
 *   prototype : int sub_40EE28(void);
 *   invocation: sub_40EE28();
 *   style     : noargs
 *
 * Input channels (firmware_state_model.input_channels):
 *   - envp  (fuzz_source=true)  -> bounded KEY=VALUE\0...\0\0 env block
 *
 * The entry reads getenv("stationIp") with a fallback to getenv("REMOTE_ADDR").
 * The runner rewrites target getenv() callsites to firmfuzz_getenv() and injects
 * a fixed-buffer environment shim plus firmfuzz_env_reset_case() at the start of
 * each testcase.  This driver only applies modeled defaults and fuzz-driven
 * overrides through the contract-allowed firmfuzz_setenv().
 *
 * The reconstructed sink is strcpy in sub_433A80; sink observation and the
 * /proc/net/arp filesystem sandbox remap are handled by the runner (provider:
 * runner_injected), so this driver must not define sink hooks or path remaps.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* --- runner-provided fixed-buffer environment shim (agent5_callable) --- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_2260c0bcb02e/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/* --- reconstructed entry point (defined in the core source) --- */
int sub_40EE28(void);

/* ---------------------------------------------------------------------------
 * Agent5-owned stdin shim (runtime_api_contract.agent5_generated_apis).
 * The entry has no reconstructed stdin consumer, but the ABI still frames the
 * bytes following the env-block terminator as stdin, so push_stdin is fed with
 * those bytes in case a future/reconstructed consumer reads them.
 * ------------------------------------------------------------------------- */
#define FIRMFUZZ_STDIN_CAP (64u * 1024u)

static unsigned char       g_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t              g_stdin_len = 0;

void set_input(const unsigned char *data, size_t size)
{
    (void)data;
    (void)size;
    g_stdin_len = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    if (!data || size == 0)
        return;
    if (size > FIRMFUZZ_STDIN_CAP - g_stdin_len)
        size = FIRMFUZZ_STDIN_CAP - g_stdin_len;
    memcpy(g_stdin_buf + g_stdin_len, data, size);
    g_stdin_len += size;
}

/* ---------------------------------------------------------------------------
 * Env-block ABI (seed layout):  KEY=VALUE\0 ... \0\0 stdin-bytes...
 *
 * The env block ends only at an empty entry (the second NUL of the double
 * NUL).  In the loop shape below, when offset points at the empty entry we
 * consume exactly that one empty-entry NUL (offset += 1), and the remaining
 * bytes begin immediately after it.
 * ------------------------------------------------------------------------- */
#define FIRMFUZZ_ENV_KEY_CAP 255u
#define FIRMFUZZ_ENV_VAL_CAP 4095u

static void firmfuzz_apply_env_block(const unsigned char *data, size_t size)
{
    size_t off = 0;

    while (off < size) {
        const unsigned char *nul;
        const unsigned char *eq;
        size_t entry_len;
        size_t key_len;
        size_t val_len;
        size_t k;
        size_t v;
        char key[FIRMFUZZ_ENV_KEY_CAP + 1];
        char val[FIRMFUZZ_ENV_VAL_CAP + 1];

        if (data[off] == '\0') {
            /* Empty entry: end of env block. Consume exactly one NUL. */
            off += 1;
            break;
        }

        nul = (const unsigned char *)memchr(data + off, '\0', size - off);
        if (!nul)
            break; /* unterminated trailing entry: stop, no more env vars */

        entry_len = (size_t)(nul - (data + off));
        eq = (const unsigned char *)memchr(data + off, '=', entry_len);
        if (eq != NULL) {
            key_len = (size_t)(eq - (data + off));
            val_len = entry_len - key_len - 1;

            k = key_len < FIRMFUZZ_ENV_KEY_CAP ? key_len : FIRMFUZZ_ENV_KEY_CAP;
            v = val_len < FIRMFUZZ_ENV_VAL_CAP ? val_len : FIRMFUZZ_ENV_VAL_CAP;

            memcpy(key, data + off, k);
            key[k] = '\0';
            memcpy(val, data + off + key_len + 1, v);
            val[v] = '\0';

            if (k > 0)
                firmfuzz_setenv(key, val, 1);
        }

        off += entry_len + 1;
    }

    /* stdin begins immediately after the empty-entry NUL. */
    if (off < size)
        push_stdin(data + off, size - off);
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
    firmfuzz_env_reset_case();
    set_input(data, size);

    /* Modeled defaults from firmware_state_model.environment_variables. */
    firmfuzz_setenv("stationIp", "", 1);
    firmfuzz_setenv("REMOTE_ADDR", "127.0.0.1", 1);

    /* Fuzz-driven overrides from the env block. */
    firmfuzz_apply_env_block(data, size);

    /* Entry invocation (runtime_api_contract.entry_binding.invocation). */
    sub_40EE28();

    return 0;
}
