/*
 * libFuzzer driver for entry function sub_40F4D4.
 *
 * Entry signature (reconstructed, from core source):
 *     int __fastcall sub_40F4D4(const char *a1, const char *a2);
 *
 * Semantics (per reconstructed.c):
 *     sub_40F4D4(a1, a2) -> sub_40F330(200, a1, a2, 0, 0);
 *     i.e. a1 is the SOAP action name and a2 the service-type URN,
 *     both consumed as "%s" arguments by the sprintf sink.
 *
 * Seed ABI (argc_argv style, per runtime_api_contract entry_binding):
 *   The fuzz block is a bounded sequence of NUL-terminated argument
 *   strings.  The first two strings are passed to the entry as the
 *   action name and service URN.  Parsing uses only bounded scans
 *   (memchr with an explicit in-buffer length); no strlen/strchr/strstr
 *   is ever applied to a Data-derived pointer before a NUL boundary is
 *   proven inside the copied buffer.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_3d1874b7ae9b/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef __fastcall
#define __fastcall
#endif

/* Explicit prototype matching the reconstructed definition. */
int __fastcall sub_40F4D4(const char *a1, const char *a2);

#define FIRMFUZZ_MAX_ARGV 8
#define FIRMFUZZ_BUF_SIZE 8192

static char firmfuzz_buf[FIRMFUZZ_BUF_SIZE];

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    size_t n;
    char *p;
    char *argv[FIRMFUZZ_MAX_ARGV + 1];
    int argc = 0;

    /* Copy the testcase into a NUL-terminated scratch buffer so every
     * argument string handed to the entry is guaranteed NUL-terminated. */
    if (Size >= FIRMFUZZ_BUF_SIZE)
        Size = FIRMFUZZ_BUF_SIZE - 1;
    n = Size;

    if (n > 0)
        memcpy(firmfuzz_buf, Data, n);
    firmfuzz_buf[n] = '\0';

    /*
     * Bounded argv framing: walk the buffer as NUL-terminated argument
     * strings.  Each iteration finds the next NUL with memchr limited to
     * the remaining bytes; a missing NUL means the rest of the buffer is
     * the final argument.  The loop is hard-bounded by FIRMFUZZ_MAX_ARGV
     * and the copied length, so it can never scan past firmfuzz_buf.
     */
    p = firmfuzz_buf;
    while (argc < FIRMFUZZ_MAX_ARGV && (size_t)(p - firmfuzz_buf) <= n) {
        char *end = memchr(p, '\0', (size_t)(firmfuzz_buf + n - p));
        argv[argc++] = p;
        if (end == NULL)
            break;
        p = end + 1;
        if ((size_t)(p - firmfuzz_buf) > n)
            break;
    }
    argv[argc] = NULL;

    /*
     * The entry consumes exactly two strings: argv[0] = action name,
     * argv[1] = service-type URN.  Missing slots fall back to "".  This
     * matches the contract entry_binding invocation sub_40F4D4(argc, argv)
     * in the argc_argv style: the fuzz-controlled argv contents, not a
     * raw integer argc, are forwarded to the sprintf sink as "%s".
     */
    sub_40F4D4(argc > 0 ? argv[0] : "", argc > 1 ? argv[1] : "");

    return 0;
}
