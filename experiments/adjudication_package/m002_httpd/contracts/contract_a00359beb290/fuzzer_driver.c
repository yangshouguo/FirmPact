/*
 * libFuzzer harness for reconstructed entry sub_41BCE4.
 * contract: contract_a00359beb290
 * sink chain: vsnprintf -> popen (command_injection)
 *
 * The attacker-controlled format string (a3) is the fuzz input. It is
 * rendered by vsnprintf into the stack buffer `sa`, and the rendered command
 * line is then passed to popen(). The runner rewrites the reconstructed
 * source's popen callsite to the shared sink hook runtime, so the command
 * argument is recorded as a sink observation and the host command is never
 * executed.
 *
 * Seed ABI: raw testcase bytes are copied into a NUL-terminated buffer and
 * passed as the format string (a3). A stack output buffer is supplied for
 * the drained child stdout (s) with a bounded size (a2).
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_a00359beb290/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41BCE4(char *s, int a2, const char *a3, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char outbuf[512];
    char fmt[512];
    size_t flen;

    if (Size == 0)
        return 0;

    flen = Size < (sizeof(fmt) - 1) ? Size : (sizeof(fmt) - 1);
    memcpy(fmt, Data, flen);
    fmt[flen] = '\0';

    sub_41BCE4(outbuf, (int)sizeof(outbuf), fmt);

    return 0;
}
