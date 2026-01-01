/*
 * LLVMFuzzerTestOneInput harness for sub_415EA0 (popen command-injection sink).
 *
 * Reconstructed entry: int sub_415EA0(char *s, int a2, const char *a3, ...);
 *
 * Source-to-sink dataflow: a3 (variadic format string) and its variadic
 * arguments are rendered by vsnprintf() into a local 0x400-byte buffer that
 * is then handed to popen() as the shell command. This harness makes the
 * format string and the substituted string arguments attacker-controlled so
 * shell metacharacters / command separators flow into the popen sink.
 *
 * popen is rewritten to sink_hook_popen by the runner's deterministic
 * post-pass on the core source; this driver only invokes the entry function
 * and never executes a host command itself.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_4d6f2e955c2d/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_415EA0(char *s, int a2, const char *a3, ...);

/*
 * Copy a bounded, NUL-terminated slice of the fuzz input into dst.
 * Bounds-checked against Size; no pointer is ever narrowed to int.
 */
static void slice_nul(char *dst, size_t cap,
                      const uint8_t *Data, size_t Size, size_t off)
{
    size_t c;

    if (off >= Size || cap == 0)
    {
        dst[0] = '\0';
        return;
    }

    c = Size - off;
    if (c > cap - 1)
        c = cap - 1;

    memcpy(dst, Data + off, c);
    dst[c] = '\0';
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char fmt[512];       /* attacker-controlled variadic format string   */
    char out[2048];      /* output buffer receiving the subprocess stdout */
    char a0[96], a1[96], a2[96], a3[96]; /* attacker-controlled %s args   */
    size_t fmt_len;
    size_t seg;
    int rc;

    if (Size == 0)
        return 0;

    /* Attacker-controlled format string, NUL-terminated. */
    fmt_len = (Size < sizeof(fmt) - 1) ? Size : (sizeof(fmt) - 1);
    memcpy(fmt, Data, fmt_len);
    fmt[fmt_len] = '\0';

    /*
     * Attacker-controlled variadic string arguments. All are passed as char*
     * so that %s reads the buffer and integer-style specifiers read the
     * pointer value as an integer without dereferencing an attacker-supplied
     * address (avoids crash-only format/arg type mismatches).
     */
    seg = (fmt_len >= 4) ? (fmt_len / 4) : 1;
    slice_nul(a0, sizeof(a0), Data, Size, 0);
    slice_nul(a1, sizeof(a1), Data, Size, seg);
    slice_nul(a2, sizeof(a2), Data, Size, seg * 2);
    slice_nul(a3, sizeof(a3), Data, Size, seg * 3);

    rc = sub_415EA0(out, (int)sizeof(out), fmt, a0, a1, a2, a3);
    (void)rc;

    return 0;
}
