/*
 * libFuzzer driver for reconstructed entry sub_411774 (0x411774).
 *
 * Vulnerability model: command_injection.
 *   sink: popen(sa, "r")  ->  runner rewrites to sink_hook_popen
 *
 * Entry signature (reconstructed):
 *   int sub_411774(char *s, int a2, const char *a3, ...)
 *   - s  : output buffer receiving command output
 *   - a2 : size of the output buffer
 *   - a3 : attacker-controlled format string expanded into the command
 *          buffer via vsnprintf() and then passed to popen().
 *
 * Seed ABI: raw bytes. The fuzz input is used as the command format string
 * (a3) after a bounded NUL-terminated copy; shell metacharacters and command
 * separators in the input are preserved verbatim through vsnprintf() into the
 * execution-sink argument so the runner hook can observe them.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition (not declared by
 * the included standard headers). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m004_httpd/contracts/contract_429bef22522b/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_411774(char *s, int a2, const char *a3, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char fmt[1024];
    char outbuf[1024];
    size_t fmt_len;

    if (Size == 0)
        return 0;

    /* Bounded, NUL-terminated copy of the fuzz bytes: the command format
     * string (a3). */
    fmt_len = Size < (sizeof(fmt) - 1) ? Size : (sizeof(fmt) - 1);
    memcpy(fmt, Data, fmt_len);
    fmt[fmt_len] = '\0';

    /* Structural output buffer (s) and its capacity (a2). The entry expands
     * the fuzzed format string into a local command buffer and reaches
     * popen(sa, "r"); the runner's sink hook records the argument without
     * executing a host command. */
    sub_411774(outbuf, (int)sizeof(outbuf), fmt);

    return 0;
}
