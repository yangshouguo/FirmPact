/*
 * FirmFuzz libFuzzer driver for entry sub_425220 (contract_a4a4a712fa52).
 *
 * Vulnerability model : command_injection
 * Sink                : popen (effective_sink, intercepted by runner sink hook)
 *
 * Reconstructed semantics of sub_425220(_BYTE *a1, int a2, int a3, ...):
 *   - builds a command string with vsnprintf(v9, 1024, a3, va) using the
 *     variadic format argument a3 (typed `int` in the decompile, semantically
 *     a `const char *` format/command string),
 *   - passes that command to popen(v9, "r"),
 *   - drains the returned stream into caller buffer a1 up to a2-1 bytes,
 *   - pclose, strips a trailing newline, returns 0 / -1.
 *
 * The attacker-controlled surface is the format/command string a3 and its
 * variadic arguments. This driver feeds the raw fuzzer bytes directly as the
 * NUL-terminated format string so the runner sink hook (popen -> sink_hook_popen)
 * records an execution-sink argument that carries the fuzz bytes. No host
 * command is executed here: the runner rewrites the popen call site and blocks
 * host execution.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_a4a4a712fa52/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned char _BYTE;

/*
 * Explicit prototype matching the reconstructed definition. The decompiler
 * typed a3 as `int`; semantically it is the vsnprintf format/command string
 * (cast to `const char *` inside the body), so it is declared at pointer width
 * here to avoid narrowing a pointer to int at the call site.
 */
int sub_425220(_BYTE *a1, int a2, const char *fmt, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    /*
     * out.guard sits immediately before out.buf. The reconstructed body strips
     * a trailing newline with a1[strlen(a1) - 1]; if the (hooked) popen stream
     * yields zero bytes, strlen(a1) == 0 and that access touches a1[-1]. The
     * guard byte keeps that read inside a valid, initialized storage object.
     */
    struct {
        char guard;
        char buf[1024];
    } out;
    char *fmt;

    if (Size == 0)
        return 0;

    /* NUL-terminate the fuzz bytes so vsnprintf reads a bounded C string and
     * the recorded popen argument matches the fuzz input exactly. */
    fmt = (char *)malloc(Size + 1);
    if (fmt == NULL)
        return 0;
    memcpy(fmt, Data, Size);
    fmt[Size] = '\0';

    out.guard = '\0';

    sub_425220((_BYTE *)out.buf, (int)sizeof(out.buf), fmt);

    free(fmt);
    return 0;
}
