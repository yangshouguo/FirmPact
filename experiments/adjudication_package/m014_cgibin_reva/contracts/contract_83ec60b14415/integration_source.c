/*
 * Reconstruction of the source-to-sink path for contract_83ec60b14415.
 *
 *   entry : sub_416540  (0x416540)
 *   sink  : popen       (0x43c17c)
 *
 * sub_416540 builds a command string from a caller-supplied format string
 * (a3) and its variadic arguments, then passes that string directly to
 * popen().  The format string and varargs are fuzz-controllable inputs and
 * must reach the sink unmodified, so this reconstruction preserves the
 * vsnprintf -> popen dataflow, the buffered-read copy loop (including the
 * FILE fast path and the LABEL_9 join), the truncation/termination and the
 * trailing-newline trim exactly as present in the target.
 *
 * The sink popen is an imported libc symbol in the target (the export for
 * 0x43c17c is a disassembly fallback whose entire body is ".extern popen");
 * there is no firmware body to reconstruct, so the standard popen provided
 * by libc is used, matching the target's import.
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* glibc's unlocked getc entry point, called directly by the target. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_83ec60b14415/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
extern int __fgetc_unlocked(FILE *stream);

/* IDA helper used by the decompilation to address the low byte of an object. */
#define LOBYTE(x) (*(unsigned char *)&(x))

/*
 * Overlay for the internal buffered-read fields of the FILE object returned
 * by popen(3).  Only the fields touched by the target are modelled, at their
 * target offsets:
 *   +0x10 read pointer
 *   +0x18 read end
 *   +0x34 chain pointer
 */
typedef struct {
    unsigned char _pad0[0x10];
    unsigned char *f_read_ptr;   /* +0x10 */
    unsigned char *_pad1[1];     /* +0x14 */
    unsigned char *f_read_end;   /* +0x18 */
    unsigned char _pad2[0x34 - 0x1c];
    void *f_chain;               /* +0x34 */
} FILE_INTERNALS;

/*
 * func-name: sub_416540
 * func-address: 0x416540
 * callers: none
 * callees: 0x43bfd8, 0x43c01c, 0x43c0e0, 0x43c104, 0x43c158, 0x43c17c
 */
int sub_416540(char *s, int a2, const char *a3, ...)
{
    FILE *v5;               /* $s1 */
    int v6;                 /* $s2 */
    int i;                  /* $s3 */
    char *IO_write_base;    /* $v0 */
    char *v9;               /* $v1 */
    char *v10;              /* $v1 */
    char *v11;              /* $s0 */
    int result;             /* $v0 */
    char sa[1028];          /* [sp+1Ch] [-404h] BYREF */
    va_list va;             /* [sp+444h] [+24h] BYREF */
    FILE_INTERNALS *fi;

    va_start(va, a3);
    vsnprintf(sa, 0x400u, a3, va);
    v5 = sink_hook_popen(sa, "r");
    if ( !v5 )
    {
        *s = 0;
        return -1;
    }
    v6 = a2 - 1;
    fi = (FILE_INTERNALS *)v5;
    for ( i = 0; i < v6; ++i )
    {
        if ( fi->f_chain )
        {
            IO_write_base = (char *)fi->f_read_ptr;
            v9 = IO_write_base + 1;
            if ( IO_write_base < (char *)fi->f_read_end )
            {
                LOBYTE(IO_write_base) = *IO_write_base;
                fi->f_read_ptr = (unsigned char *)v9;
                goto LABEL_9;
            }
            IO_write_base = (char *)__fgetc_unlocked(v5);
        }
        else
        {
            IO_write_base = (char *)fgetc(v5);
        }
        if ( IO_write_base == (char *)-1 )
            break;
LABEL_9:
        v10 = &s[i];
        *v10 = (char)IO_write_base;
    }
    s[i] = 0;
    pclose(v5);
    v11 = &s[strlen(s) - 1];
    result = 0;
    if ( *v11 == 10 )
        *v11 = 0;
    return result;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: __fgetc_unlocked */
int __fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}
