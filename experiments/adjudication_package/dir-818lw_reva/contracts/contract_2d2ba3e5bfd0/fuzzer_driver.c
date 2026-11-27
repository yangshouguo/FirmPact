#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_2d2ba3e5bfd0/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F508(const char *a1, const char *a2);

#define FIRMFUZZ_MAX_ARGC 8

/*
 * Harness seed ABI (argc_argv style over a bytes input channel):
 *   Data is split into NUL-terminated argv entries via a bounded '\0' scan.
 *   argv[0] -> sub_40F508 a1 (first %s argument of the SOAP response body)
 *   argv[1] -> sub_40F508 a2 (second %s argument of the SOAP response body)
 *
 * The reconstructed entry signature is two const char* arguments, so the
 * first two fuzz-derived argv entries are passed directly as those two
 * pointer-width string parameters. No pointer is narrowed to an integer.
 */
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    const char *argv[FIRMFUZZ_MAX_ARGC + 1];
    char *buf;
    size_t argc = 0;
    size_t off = 0;

    buf = (char *)malloc(Size + 1);
    if (buf == NULL)
        return 0;

    memcpy(buf, Data, Size);
    buf[Size] = '\0';

    while (off < Size && argc < FIRMFUZZ_MAX_ARGC) {
        char *nul;

        argv[argc++] = buf + off;
        nul = (char *)memchr(buf + off, '\0', Size - off);
        if (nul == NULL)
            break; /* remaining bytes form one final argument */
        off = (size_t)(nul - buf) + 1;
    }
    argv[argc] = NULL;

    {
        const char *a1 = (argc > 0) ? argv[0] : "";
        const char *a2 = (argc > 1) ? argv[1] : "";

        sub_40F508(a1, a2);
    }

    free(buf);
    return 0;
}
