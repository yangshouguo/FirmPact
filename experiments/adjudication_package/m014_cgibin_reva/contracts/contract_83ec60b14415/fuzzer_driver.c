/*
 * libFuzzer driver for reconstructed entry: sub_416540 (0x416540)
 *
 *   sink  : popen   (command_injection)
 *
 * sub_416540(char *s, int a2, const char *a3, ...) builds a shell command
 * from the caller-supplied format string a3 (and its variadic arguments) via
 * vsnprintf() and hands the result directly to popen().  The format string
 * is the attacker-controlled, sink-relevant input, so the fuzzed testcase
 * bytes are delivered as a3.  The runner deterministically rewrites the
 * reconstructed popen() callsite to the shared sink_hook_popen observation
 * runtime; this driver itself performs no host command execution.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Reconstructed entry definition (see phase_03 core source). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_83ec60b14415/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_416540(char *s, int a2, const char *a3, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char out[1028];   /* caller output buffer written by the read loop */
    char fmt[1028];   /* bounded NUL-terminated view of the fuzz bytes */
    size_t n;
    int va0 = 0, va1 = 0, va2 = 0, va3 = 0;

    n = (Size >= sizeof(fmt)) ? (sizeof(fmt) - 1) : Size;
    memcpy(fmt, Data, n);
    fmt[n] = '\0';

    /*
     * a3 = fuzzed format string (the command template that reaches popen).
     * Passing real stack storage as sentinel varargs keeps vsnprintf() from
     * chasing garbage stack memory when the fuzzed format contains
     * conversion specifiers.
     */
    sub_416540(out, (int)sizeof(out), fmt, &va0, &va1, &va2, &va3);

    return 0;
}
