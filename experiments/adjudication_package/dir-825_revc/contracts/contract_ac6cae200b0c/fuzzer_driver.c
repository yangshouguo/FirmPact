/*
 * libFuzzer driver for decompiled entry function: proc_open (0x417130).
 *
 * Source-to-sink path: proc_open (entry) -> execl (command-injection sink).
 *
 * Seed ABI (explicit, bounded):
 *   [ env_block ][ command ]
 *
 *   env_block : zero or more "KEY=VALUE\0" entries, terminated by a single
 *               empty entry ("\0"). Each entry is installed into the modeled
 *               firmware environment via firmfuzz_setenv(key, value, 1).
 *               The env block ends only at the empty entry; the command bytes
 *               begin immediately after that empty-entry NUL.
 *   command   : remaining bytes, bounded and NUL-terminated. This is passed to
 *               proc_open as a2 and forwarded verbatim to
 *               execl(shell, shell, "-c", a2, NULL), so shell-metacharacter
 *               payloads reach the execution sink.
 *
 * If the input contains no NUL-terminated KEY=VALUE structure (e.g. a plain
 * command string without a NUL), the entire input is treated as the command.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define FIRMFUZZ_MAX_CMD 4096
#define FIRMFUZZ_MAX_KEY  256
#define FIRMFUZZ_MAX_VAL 4096

/* Runner-provided fixed-buffer environment shim (allowlisted for this target). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-825_revc/contracts/contract_ac6cae200b0c/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-825_revc/contracts/contract_ac6cae200b0c/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/* Reconstructed source-to-sink path (phase_03 core sources). */
int proc_open(int *a1, const char *a2);
unsigned int proc_close(int *a1);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_env_reset_case();
    firmfuzz_set_current_input((const unsigned char *)data, size);
    int a1[10] = {0};           /* 10-int descriptor block written by proc_open */
    char cmd[FIRMFUZZ_MAX_CMD];
    size_t off = 0;

    /* Modeled environment defaults (firmware_state_model). */
    firmfuzz_setenv("SHELL", "/bin/sh", 1);          /* binary_getenv; source fallback */
    firmfuzz_setenv("REQUEST_METHOD", "POST", 1);
    firmfuzz_setenv("CONTENT_TYPE", "application/x-www-form-urlencoded", 1);
    firmfuzz_setenv("CONTENT_LENGTH", "0", 1);
    firmfuzz_setenv("QUERY_STRING", "", 1);
    firmfuzz_setenv("HTTP_COOKIE", "", 1);
    firmfuzz_setenv("HTTP_SOAPACTION", "", 1);

    /* Optional env block: KEY=VALUE\0 ... terminated by an empty entry. */
    while (off < size && data[off] != '\0') {
        const uint8_t *nul = (const uint8_t *)memchr(data + off, '\0', size - off);
        if (nul == NULL) {
            /* No NUL terminator: remaining bytes are the command, not env. */
            break;
        }
        size_t entry_len = (size_t)(nul - (data + off));
        const uint8_t *eq = (const uint8_t *)memchr(data + off, '=', entry_len);
        if (eq != NULL) {
            size_t key_len = (size_t)(eq - (data + off));
            size_t val_len = entry_len - key_len - 1;
            if (key_len > 0 && key_len < FIRMFUZZ_MAX_KEY && val_len < FIRMFUZZ_MAX_VAL) {
                char key[FIRMFUZZ_MAX_KEY];
                char val[FIRMFUZZ_MAX_VAL];
                memcpy(key, data + off, key_len);
                key[key_len] = '\0';
                memcpy(val, eq + 1, val_len);
                val[val_len] = '\0';
                firmfuzz_setenv(key, val, 1);
            }
        }
        off += entry_len + 1;   /* consume entry plus its terminating NUL */
    }
    if (off < size && data[off] == '\0') {
        off += 1;               /* consume exactly the empty-entry NUL */
    }

    /* Command: remaining bytes, bounded and NUL-terminated. */
    {
        size_t cmd_len = size - off;
        if (cmd_len >= FIRMFUZZ_MAX_CMD) {
            cmd_len = FIRMFUZZ_MAX_CMD - 1;
        }
        memcpy(cmd, data + off, cmd_len);
        cmd[cmd_len] = '\0';
    }

    /* Invoke the entry. On success the parent records the child pid in a1[9];
     * reap it so repeated testcases do not accumulate zombies. */
    if (proc_open(a1, cmd) == 0) {
        (void)proc_close(a1);
    }

    return 0;
}
