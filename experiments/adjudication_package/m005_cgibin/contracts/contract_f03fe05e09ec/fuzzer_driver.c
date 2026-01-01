/*
 * libFuzzer harness for decompiled entry sub_40F468.
 *
 * Reconstructed entry signature (mips o32): int sub_40F468(const char *a1,
 * const char *a2). a1 (action/service name) and a2 (service type URI) are the
 * two attacker-reachable strings that flow into the sprintf-based SOAP
 * response builder sub_40F290. The effective sink is sprintf writing into a
 * fixed char s[4100] stack buffer, so long attacker-controlled %s arguments
 * overrun the buffer (vulnerability_model: memory_corruption / format_string).
 *
 * Framing: entry_binding.style == "argc_argv", input channel "bytes". The
 * testcase is copied into a bounded, NUL-terminated buffer and tokenized into
 * an argv-style pair of strings; argv[0] and argv[1] are passed as a1/a2.
 *
 * No environment variables, filesystem fixtures, or stdin/socket channels are
 * modeled for this contract (firmware_state_model: environment_variables [],
 * filesystem_fixtures [], filesystem_sandbox_policy.enabled == false).
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Explicit prototype matching the reconstructed entry definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_f03fe05e09ec/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F468(const char *a1, const char *a2);

#define FIRMFUZZ_MAX_INPUT (64 * 1024)

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    if (Size == 0)
        return 0;

    /* Bound the working copy. The target buffer is char s[4100], so 64 KiB of
     * attacker string data is ample to reach and overrun it. */
    const size_t cap = (Size > FIRMFUZZ_MAX_INPUT) ? FIRMFUZZ_MAX_INPUT : Size;

    char *buf = (char *)malloc(cap + 1);
    if (buf == NULL)
        return 0;
    memcpy(buf, Data, cap);
    buf[cap] = '\0';

    /* argv-style tokenization: split the bounded copy into two strings at the
     * first embedded NUL. When there is no embedded NUL, split at the midpoint
     * so both argument slots receive fuzzed data. */
    const char *argv[2];
    char *nul = memchr(buf, '\0', cap);
    if (nul != NULL) {
        argv[0] = buf;
        argv[1] = nul + 1;   /* empty string when the NUL is the final byte */
    } else {
        const size_t mid = cap / 2;
        buf[mid] = '\0';
        argv[0] = buf;
        argv[1] = buf + mid;
    }

    sub_40F468(argv[0], argv[1]);

    free(buf);
    return 0;
}
