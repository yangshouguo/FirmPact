/*
 * libFuzzer driver for reconstructed entry sub_40B280 (0x40b280).
 *
 * Entry path: sub_40B280 -> strcpy((char *)(a1 + 256), string) at 0x43aef8.
 *   `string` is the parsed `uid=<value>` HTTP_COOKIE value, or the
 *   REMOTE_ADDR fallback. The caller (authenticationcgi_main @ 0x40c0f0)
 *   passes a 512-byte stack buffer (char v39[512]) as the argument, so the
 *   sink writes into a1+256 with only 256 bytes of room remaining.
 *
 * Fuzz framing (env-block ABI): the testcase bytes are a sequence of
 * KEY=VALUE\0 entries terminated by an empty entry (\0\0). Each entry is
 * applied to the modeled firmware environment via firmfuzz_setenv(). The
 * fuzzable request-metadata variables (HTTP_COOKIE, QUERY_STRING,
 * HTTP_SOAPACTION) are therefore attacker controlled, while non-fuzzable
 * model defaults (REMOTE_ADDR, REQUEST_METHOD, ...) are re-asserted last so
 * they cannot be overridden by the fuzz input.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Runner-generated fixed-buffer firmware environment shim
 * (agent5_callable_apis). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_b1d26deb0fca/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/*
 * Reconstructed entry. The decompiler typed the parameter as `int`, but
 * entry_state_init records it as a 512-byte caller stack buffer
 * (authenticationcgi_main: char v39[512]; sub_40B280((int)v39)).
 * Pass it at pointer width so the address survives the ABI.
 */
int sub_40B280(char *a1);

#define FUZZ_ENV_KEY_MAX   256u
#define FUZZ_ENV_VALUE_MAX 2048u

/* Process one bounded KEY=VALUE entry (entry_len bytes, no NUL assumed). */
static void fuzz_env_entry(const unsigned char *entry, size_t entry_len)
{
    const unsigned char *eq;
    size_t key_len;
    size_t val_len;
    char key[FUZZ_ENV_KEY_MAX];
    char val[FUZZ_ENV_VALUE_MAX];

    if (entry_len == 0)
        return;

    eq = memchr(entry, '=', entry_len);
    if (!eq)
        return; /* not a KEY=VALUE entry */

    key_len = (size_t)(eq - entry);
    val_len = entry_len - key_len - 1;

    if (key_len >= sizeof(key))
        key_len = sizeof(key) - 1;
    if (val_len >= sizeof(val))
        val_len = sizeof(val) - 1;

    memcpy(key, entry, key_len);
    key[key_len] = '\0';
    memcpy(val, eq + 1, val_len);
    val[val_len] = '\0';

    firmfuzz_setenv(key, val, 1);
}

/*
 * Bounded env-block scan: KEY=VALUE\0 ... KEY=VALUE\0 \0 <stdin...>.
 * The env block ends only at an empty entry (double NUL). When offset points
 * at the empty entry, consume exactly that one NUL (offset += 1); stdin would
 * begin immediately after it. This entry has no stdin consumer, so remaining
 * bytes are ignored.
 */
static void fuzz_env_block(const unsigned char *data, size_t size)
{
    size_t offset = 0;

    while (offset < size) {
        const unsigned char *entry;
        const unsigned char *nul;
        size_t remaining;
        size_t entry_len;

        if (data[offset] == '\0') {
            /* Empty entry terminates the env block; consume exactly one NUL. */
            offset += 1;
            break;
        }

        entry = data + offset;
        remaining = size - offset;
        nul = memchr(entry, '\0', remaining);
        if (!nul) {
            /* Unterminated final entry: process the bounded remainder. */
            fuzz_env_entry(entry, remaining);
            break;
        }

        entry_len = (size_t)(nul - entry);
        fuzz_env_entry(entry, entry_len);
        offset += entry_len + 1;
    }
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
    char v39[512];

    /* Modeled environment defaults (firmware_state_model). */
    firmfuzz_setenv("HTTP_COOKIE", "", 0);
    firmfuzz_setenv("REMOTE_ADDR", "127.0.0.1", 0);
    firmfuzz_setenv("REQUEST_METHOD", "POST", 0);
    firmfuzz_setenv("CONTENT_TYPE", "application/x-www-form-urlencoded", 0);
    firmfuzz_setenv("CONTENT_LENGTH", "0", 0);
    firmfuzz_setenv("QUERY_STRING", "", 0);
    firmfuzz_setenv("HTTP_SOAPACTION", "", 0);

    /* Apply fuzz-controlled KEY=VALUE entries (overwrite=1). */
    if (size != 0)
        fuzz_env_block(data, size);

    /* Non-fuzzable model defaults win over any fuzz-supplied override. */
    firmfuzz_setenv("REMOTE_ADDR", "127.0.0.1", 1);
    firmfuzz_setenv("REQUEST_METHOD", "POST", 1);
    firmfuzz_setenv("CONTENT_TYPE", "application/x-www-form-urlencoded", 1);
    firmfuzz_setenv("CONTENT_LENGTH", "0", 1);

    /* Caller-shaped argument: 512-byte stack buffer (char v39[512]). */
    memset(v39, 0, sizeof(v39));
    sub_40B280(v39);

    return 0;
}
