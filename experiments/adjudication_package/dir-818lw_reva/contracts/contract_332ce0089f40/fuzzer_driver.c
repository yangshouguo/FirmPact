/*
 * libFuzzer harness driver for reconstructed entry function sub_414464.
 *
 *   contract : contract_332ce0089f40
 *   entry    : sub_414464  (const char *a1, FILE *a2)
 *   sink     : popen       (command_injection)
 *
 * The entry function opens a command stream via popen(a1, "r") and copies
 * bytes read from that stream into the output stream a2 until EOF.  The
 * attacker-controlled input is the command string a1; fuzz bytes are passed
 * verbatim (NUL-terminated, shell metacharacters preserved) so the runner's
 * deterministic post-pass rewrites the reconstructed popen() callsite to the
 * sink hook, which records the argument without executing the command.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The decompiler's calling-convention qualifier has no meaning on this
 * target and is neutralised in reconstructed.c; keep the prototype
 * compatible. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_332ce0089f40/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef __fastcall
#define __fastcall
#endif

/* Firmware _IO_FILE layout (MIPS32, 4-byte pointers), matching
 * reconstructed.c so the output stream passed as a2 is structurally valid. */
typedef struct _IO_FILE FILE;

struct _IO_FILE
{
    int              _flags;            /* 0x00 */
    char            *_IO_read_ptr;      /* 0x04 */
    char            *_IO_read_end;      /* 0x08 */
    char            *_IO_read_base;     /* 0x0C */
    char            *_IO_write_base;    /* 0x10 */
    char            *_IO_write_ptr;     /* 0x14 */
    char            *_IO_write_end;     /* 0x18 */
    char            *_IO_buf_base;      /* 0x1C */
    char            *_IO_buf_end;       /* 0x20 */
    char            *_IO_save_base;     /* 0x24 */
    char            *_IO_backup_base;   /* 0x28 */
    char            *_IO_save_end;      /* 0x2C */
    void            *_markers;          /* 0x30 */
    struct _IO_FILE *_chain;            /* 0x34 */
    int              _fileno;           /* 0x38 */
    int              _flags2;           /* 0x3C */
};

/* Reconstructed entry function (defined in reconstructed.c). */
int __fastcall sub_414464(const char *a1, FILE *a2);

#define CMD_BUF_MAX   4096
#define OUT_BUF_MAX   4096

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    static char cmd_buf[CMD_BUF_MAX];
    static char out_buf[OUT_BUF_MAX];
    static FILE out_stream;

    /* Bounded, NUL-terminated command string.  Copying verbatim preserves
     * shell metacharacters (;, |, &, $, `, ...) for the command_injection
     * sink evidence. */
    size_t cmd_len = size;
    if (cmd_len > CMD_BUF_MAX - 1)
        cmd_len = CMD_BUF_MAX - 1;
    if (cmd_len > 0)
        memcpy(cmd_buf, data, cmd_len);
    cmd_buf[cmd_len] = '\0';

    /* Self-contained output stream so the post-sink copy loop writes into a
     * local buffer instead of dereferencing uninitialized pointers.  A
     * non-NULL _chain selects the direct _IO_write_base path; _IO_buf_base
     * marks the end of the writable region, after which _fputc_unlocked
     * writes into the same bounded buffer via _IO_write_ptr/_IO_write_end. */
    memset(&out_stream, 0, sizeof(out_stream));
    out_stream._chain         = &out_stream;
    out_stream._IO_write_base = out_buf;
    out_stream._IO_write_ptr  = out_buf;
    out_stream._IO_write_end  = out_buf + OUT_BUF_MAX;
    out_stream._IO_buf_base   = out_buf + OUT_BUF_MAX;
    out_stream._IO_buf_end    = out_buf + OUT_BUF_MAX;

    (void)sub_414464(cmd_buf, &out_stream);

    return 0;
}
