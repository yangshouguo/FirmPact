/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry sub_41BC70 (0x41bc70).
 *
 * Contract: contract_30f469b465c1
 *   entry        : sub_41BC70
 *   entry style  : custom (varargs: int sub_41BC70(char *format, ...))
 *   sink chain   : vsnprintf(s, 0x400, format, arg) -> system(s)
 *   vuln class   : command_injection (format-to-execution wrapper)
 *
 * Input channel (bytes): the fuzzed testcase bytes are delivered as the
 * attacker-controlled `format` string. Format content flows through
 * vsnprintf into the 1028-byte stack buffer `s`, which is then passed to
 * system(). Shell metacharacters and command separators injected into the
 * format string are therefore preserved into the execution sink argument.
 *
 * The runner performs deterministic sink-hook enforcement (system ->
 * sink_hook_system) and injects current-testcase correlation; this driver
 * does not implement or call any runner-managed sink observation API and
 * does not emit any fixed sink observations.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry prototype (matches core source definition). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_30f469b465c1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41BC70(char *format, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char *format;
    char arg_string[64];

    if (Size == 0) {
        return 0;
    }

    /* Fuzzed bytes become the NUL-terminated format string. */
    format = (char *)malloc(Size + 1);
    if (format == NULL) {
        return 0;
    }
    memcpy(format, Data, Size);
    format[Size] = '\0';

    /*
     * Benign variadic arguments supplied as valid string pointers so common
     * format specifiers (%s, %d, %x, %p, %c, %n, ...) can be exercised
     * without forcing va_arg to dereference attacker-influenced pointer
     * values. The command-injection payload travels through `format` itself
     * into the system() sink argument.
     */
    memset(arg_string, 'A', sizeof(arg_string) - 1);
    arg_string[sizeof(arg_string) - 1] = '\0';

    sub_41BC70(format,
               (char *)arg_string, (char *)arg_string,
               (char *)arg_string, (char *)arg_string,
               (char *)arg_string, (char *)arg_string,
               (char *)arg_string, (char *)arg_string);

    free(format);
    return 0;
}
