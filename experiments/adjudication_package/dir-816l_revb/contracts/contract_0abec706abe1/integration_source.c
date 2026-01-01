/*
 * Reconstruction of the bounded source-to-sink path.
 *
 *   entry : sub_414200 (0x414200)   must_preserve=true
 *   sink  : popen     (0x43aeec)    must_preserve=true
 *
 * sub_414200 executes the shell command a1 through popen(3) with mode "r",
 * then copies the child's stdout into the caller buffer a2 one byte at a
 * time until the buffer is one short of full (a3 - 1 bytes) or EOF is seen.
 * It NUL-terminates, closes the pipe, and strips a single trailing newline.
 *
 * Sink handling: `popen` is an imported libc symbol in the target image
 * (see disassembly/43AEEC.asm: export-type "disassembly-fallback",
 * body ".extern popen"), so it is preserved as the libc endpoint declared
 * by <stdio.h>. Its command argument a1 is the source and is passed through
 * unchanged, keeping the source-to-sink edge intact.
 *
 * Callees fgetc/pclose/strlen are libc entry points. `_fgetc_unlocked` is the
 * target libc's internal unlocked reader reached by the compiler-inlined
 * buffered getc fast path; the shim below maps it onto the host library's
 * fgetc_unlocked(3) so the callsite stays intact and linkable.
 */

#include <stdio.h>
#include <string.h>

/* IDA LOBYTE() low-byte accessor: LOBYTE(x) = y stores y in the least
 * significant byte of the lvalue x (little-endian MIPS target). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_0abec706abe1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef LOBYTE
#define LOBYTE(x) (*(unsigned char *)&(x))
#endif

/* Linkable shim for the libc internal unlocked character reader. */
int _fgetc_unlocked(FILE *stream)
{
    return fgetc_unlocked(stream);
}

int sub_414200(const char *a1, char *a2, int a3)
{
    FILE *v4;            /* $s1 */
    unsigned int i;      /* $s2 */
    char *IO_write_base; /* $v0 */
    char *v7;            /* $v1 */
    char *v8;            /* $v1 */
    char *v9;            /* $s0 */
    int result;          /* $v0 */

    v4 = sink_hook_popen(a1, "r");
    if ( !v4 )
    {
        *a2 = 0;
        return -1;
    }

    for ( i = 0; i < a3 - 1; ++i )
    {
        if ( v4->_chain )
        {
            IO_write_base = v4->_IO_write_base;
            v7 = IO_write_base + 1;
            if ( IO_write_base < v4->_IO_write_end )
            {
                LOBYTE(IO_write_base) = *IO_write_base;
                v4->_IO_write_base = v7;
                goto LABEL_9;
            }
            IO_write_base = (char *)_fgetc_unlocked(v4);
        }
        else
        {
            IO_write_base = (char *)fgetc(v4);
        }
        if ( IO_write_base == (char *)-1 )
            break;
LABEL_9:
        v8 = (char *)&a2[i];
        *v8 = (char)IO_write_base;
    }

    a2[i] = 0;
    pclose(v4);
    v9 = &a2[strlen(a2) - 1];
    result = 0;
    if ( *v9 == 10 )
        *v9 = 0;
    return result;
}
