/*
 * libFuzzer driver for reconstructed entry sub_40C188 (contract_1a21a78aa305).
 *
 * Entry style: noargs int entry -> int sub_40C188(void);
 * Input channel: bytes (env block) -> the entry reads firmware state via
 *   nvram_get_int()/nvram_safe_get(), which resolve to getenv(); the runner
 *   rewrites those getenv() callsites to firmfuzz_getenv(). This driver
 *   parses the fuzz input as an env block and installs each KEY=VALUE entry
 *   through the runner-provided firmfuzz_setenv().
 *
 * Env-block seed ABI: entries are KEY=VALUE\0 ... \0\0 (an empty entry, i.e.
 * a double NUL, terminates the block). Stdin begins immediately after the
 * empty-entry NUL; this target declares no stdin channel, so remaining bytes
 * are simply not consumed.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Reconstructed entry function (defined in the core source). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_1a21a78aa305/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40C188(void);

/* Runner-generated fixed-buffer environment shim (agent5 callable). */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

#define KEY_CAP 128
#define VAL_CAP 1024

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char key[KEY_CAP];
    char val[VAL_CAP];
    size_t off = 0;

    while (off < Size)
    {
        const uint8_t *nul =
            (const uint8_t *)memchr(Data + off, '\0', Size - off);
        if (!nul)
            break; /* no terminating NUL for this entry; stop parsing */

        size_t entry_len = (size_t)(nul - (Data + off));

        if (entry_len == 0)
        {
            /* Empty entry: end of the env block. Consume exactly the one
             * empty-entry NUL so stdin (if any) starts immediately after it. */
            off += 1;
            break;
        }

        const uint8_t *eq =
            (const uint8_t *)memchr(Data + off, '=', entry_len);
        if (eq)
        {
            size_t key_len = (size_t)(eq - (Data + off));
            size_t val_len = entry_len - key_len - 1;
            size_t k = key_len < (KEY_CAP - 1) ? key_len : (KEY_CAP - 1);
            size_t v = val_len < (VAL_CAP - 1) ? val_len : (VAL_CAP - 1);

            if (key_len > 0)
            {
                memcpy(key, Data + off, k);
                key[k] = '\0';
                memcpy(val, eq + 1, v);
                val[v] = '\0';
                firmfuzz_setenv(key, val, 1);
            }
        }

        off += entry_len + 1; /* advance past entry and its NUL */
    }

    (void)sub_40C188();
    return 0;
}
