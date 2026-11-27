#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * libFuzzer driver for reconstructed entry sub_40F7F8
 * (contract_808bc1c2d86f / m005_cgibin, MIPS o32 source-to-sink path
 *  sub_40F7F8 -> sub_40F6B4 -> lxmldbc_system -> system).
 *
 * Fuzz framing (env block + argv):
 *   [ KEY=VALUE\0 ... KEY=VALUE\0 ] [ \0 (empty entry ends env block) ]
 *   [ argv strings, NUL-separated ]
 *
 * The runner injects firmfuzz_env_reset_case() at the top of this function
 * and rewrites target getenv() callsites to firmfuzz_getenv(). We only call
 * the allowed shim firmfuzz_setenv() here; all sink hooks (system/printf/
 * sendto/connect/unlink) are applied by the runner's deterministic post-pass.
 */

/* Runner-generated fixed-buffer firmware environment shim.
 * Listed in agent5_callable_apis; implemented by the runner. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_808bc1c2d86f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_808bc1c2d86f/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/* Reconstructed entry: SOAP action handler.
 * a1 = service string, a2 = action string, a3 = ixml document pointer. */
int sub_40F7F8(const char *a1, const char *a2, int a3);

#define FIRMFUZZ_MAX_ENV_KEY   128
#define FIRMFUZZ_MAX_ENV_VAL   1024
#define FIRMFUZZ_MAX_ARGC      32
#define FIRMFUZZ_ARGV_BUF_SIZE 4096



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
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    size_t off = 0;

    /* Non-fuzzable modeled environment defaults (firmware state model). */
    firmfuzz_setenv("REMOTE_ADDR", "127.0.0.1", 1);
    firmfuzz_setenv("REQUEST_METHOD", "POST", 1);
    firmfuzz_setenv("CONTENT_TYPE", "application/x-www-form-urlencoded", 1);
    firmfuzz_setenv("CONTENT_LENGTH", "0", 1);
    firmfuzz_setenv("QUERY_STRING", "", 1);
    firmfuzz_setenv("HTTP_COOKIE", "", 1);
    firmfuzz_setenv("HTTP_SOAPACTION", "", 1);

    /* Fuzz-driven env block: KEY=VALUE\0 ... terminated by an empty entry.
     * Bounded scans only (memchr), no strlen/strchr/strstr on fuzz bytes. */
    while (off < Size) {
        if (Data[off] == '\0') {
            off += 1;  /* consume exactly the empty-entry NUL */
            break;
        }
        const uint8_t *nul = (const uint8_t *)memchr(Data + off, '\0', Size - off);
        if (nul == NULL)
            break;
        size_t elen = (size_t)(nul - (Data + off));
        const uint8_t *eq = (const uint8_t *)memchr(Data + off, '=', elen);
        if (eq != NULL) {
            size_t klen = (size_t)(eq - (Data + off));
            size_t vlen = elen - klen - 1;
            if (klen > 0 && klen < FIRMFUZZ_MAX_ENV_KEY &&
                vlen < FIRMFUZZ_MAX_ENV_VAL) {
                char key[FIRMFUZZ_MAX_ENV_KEY];
                char val[FIRMFUZZ_MAX_ENV_VAL];
                memcpy(key, Data + off, klen);
                key[klen] = '\0';
                memcpy(val, eq + 1, vlen);
                val[vlen] = '\0';
                firmfuzz_setenv(key, val, 1);
            }
        }
        off += elen + 1;
    }

    /* Build argv from the remaining testcase bytes (NUL-separated strings). */
    static char argv_buf[FIRMFUZZ_ARGV_BUF_SIZE];
    char *argv[FIRMFUZZ_MAX_ARGC];
    int argc = 0;
    size_t pos = off;
    size_t used = 0;

    argv[argc++] = "sub_40F7F8";  /* argv[0] = program name */

    while (pos < Size && argc < FIRMFUZZ_MAX_ARGC) {
        const uint8_t *nul = (const uint8_t *)memchr(Data + pos, '\0', Size - pos);
        if (nul == NULL)
            break;
        size_t slen = (size_t)(nul - (Data + pos));
        if (slen == 0) {
            pos += 1;
            continue;
        }
        if (used + slen + 1 > FIRMFUZZ_ARGV_BUF_SIZE)
            break;
        memcpy(argv_buf + used, Data + pos, slen);
        argv_buf[used + slen] = '\0';
        argv[argc++] = argv_buf + used;
        used += slen + 1;
        pos += slen + 1;
    }

    /* SOAP service / action are attacker-controlled strings from argv.
     * The ixml document pointer is kept NULL: the harness cannot build a real
     * libupnp document, and a NULL document keeps the XML traversal path (and
     * the socket/command subroutines) safely unreachable without crashing. */
    const char *service = (argc > 1) ? argv[1] : "upnp:ssr";
    const char *action  = (argc > 2) ? argv[2] : "NewMessage";

    sub_40F7F8(service, action, 0);
    return 0;
}
