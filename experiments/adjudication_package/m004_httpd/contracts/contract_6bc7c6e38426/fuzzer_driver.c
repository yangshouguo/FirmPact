/*
 * libFuzzer driver for reconstructed entry sub_411700 (0x411700).
 *
 * sub_411700 is a variadic command builder: it formats its arguments into a
 * 1028-byte stack buffer (max 0x400 bytes written) with vsnprintf() and hands
 * the resulting string directly to system(). The sink is command_injection;
 * the runner's deterministic post-pass rewrites the system() call in the
 * reconstructed core source to the shared sink-hook runtime, so this driver
 * only needs to route fuzzed bytes into the entry so they propagate verbatim
 * into the sink argument.
 *
 * Routing strategy:
 *   - The fuzz payload is NUL-terminated and passed as a "%s" variadic
 *     argument with a fixed, well-defined format string. This keeps the
 *     variadic call fully defined for every input (no % specifiers from the
 *     payload are ever interpreted) while every byte of the payload -- including
 *     shell metacharacters and command separators -- is copied literally by
 *     vsnprintf() into the buffer handed to system().
 *   - No runtime APIs are called here: the contract's agent5_callable_apis and
 *     agent5_generated_apis are empty, and firmfuzz_setenv/getenv/set_input/
 *     push_stdin/usock_recv are forbidden. The entry has no getenv/stdin/socket
 *     inputs; its sole external input is the raw bytes channel.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry signature (variadic command builder). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m004_httpd/contracts/contract_6bc7c6e38426/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_411700(char *format, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *payload;

    if (Size == 0) {
        return 0;
    }

    /* NUL-terminate the fuzz input so it can be consumed as a %s argument. */
    payload = (char *)malloc(Size + 1);
    if (payload == NULL) {
        return 0;
    }
    memcpy(payload, Data, Size);
    payload[Size] = '\0';

    /* Fixed format string keeps the variadic call well-defined. The payload
     * propagates verbatim through vsnprintf() into the sink buffer. */
    sub_411700("%s", payload);

    free(payload);
    return 0;
}
