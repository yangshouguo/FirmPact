/*
 * libFuzzer harness for reconstructed firmware entry sub_424FC4.
 *
 * Reconstructed signature (from core source):
 *     int sub_424FC4(int a1, _BYTE *a2, int a3)
 *
 * The firmware entry runs the NUL-terminated command string in a1 through
 * popen(a1, "r"), drains the child stdout into the caller buffer a2
 * (capacity a3), NUL-terminates the result, strips one trailing newline and
 * returns 0 (or -1 with an empty buffer on popen failure).
 *
 * Vulnerability model: command_injection at the popen() sink.  The runner's
 * deterministic sink-hook pass rewrites the popen() callsite to
 * sink_hook_popen(), which records the command argument and blocks host
 * execution.  This driver therefore only needs to (a) deliver
 * attacker-controlled bytes into the command string and (b) keep the output
 * buffer structurally valid.
 *
 * ABI note on a1: the reconstruction types a1 as `int` because the firmware
 * is a 32-bit image whose $a0 register is pointer width.  On a 64-bit host
 * the command buffer is allocated with MAP_32BIT so its address lives in the
 * low 32 bits and round-trips losslessly through the `int` parameter
 * (falling back to malloc() when MAP_32BIT is unavailable).  a2 is already a
 * true pointer in the signature and is passed at full pointer width.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_d8b51466b706/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#if defined(__linux__) && defined(__x86_64__)
#include <sys/mman.h>
#endif

typedef unsigned char _BYTE;

/* Reconstructed entry definition lives in the phase-3 core source file. */
int sub_424FC4(int a1, _BYTE *a2, int a3);

#define SUB_424FC4_CMD_CAP 512u
#define SUB_424FC4_OUT_CAP 512u

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    static char *cmd_buf = NULL;
    size_t n;

    /* One-time allocation of a low-address command buffer.  MAP_32BIT keeps
     * the pointer within the low 2 GiB so the 32-bit firmware ABI parameter
     * round-trips without losing any pointer bits. */
    if (cmd_buf == NULL) {
#if defined(__linux__) && defined(__x86_64__)
        void *p = mmap(NULL, SUB_424FC4_CMD_CAP, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
        cmd_buf = (p == MAP_FAILED) ? (char *)malloc(SUB_424FC4_CMD_CAP)
                                    : (char *)p;
#else
        cmd_buf = (char *)malloc(SUB_424FC4_CMD_CAP);
#endif
        if (cmd_buf == NULL)
            return 0;
    }

    /* Frame the testcase bytes as a NUL-terminated command string. */
    n = Size < (SUB_424FC4_CMD_CAP - 1u) ? Size : (SUB_424FC4_CMD_CAP - 1u);
    memcpy(cmd_buf, Data, n);
    cmd_buf[n] = '\0';

    {
        _BYTE out[SUB_424FC4_OUT_CAP];

        memset(out, 0, sizeof(out));

        /* a1 holds a pointer in the 32-bit firmware ABI; the MAP_32BIT
         * allocation above guarantees the uintptr_t->int conversion is
         * value-preserving (address < 2^31).  a2/a3 are the output buffer
         * pointer and capacity, passed at pointer width. */
        sub_424FC4((int)(uintptr_t)cmd_buf, out, (int)sizeof(out));
    }

    return 0;
}
