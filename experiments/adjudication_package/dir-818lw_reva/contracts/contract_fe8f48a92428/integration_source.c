/*
 * Reconstruction of the bounded source-to-sink path:
 *
 *     sub_414330 (0x414330)  ->  popen (0x43aef0)
 *
 * Source : entry parameter a1 -- the shell command string (external / fuzz bytes).
 * Sink   : popen(a1, "r") -- C-library import that runs a1 through the shell.
 *
 * sub_414330() executes a shell command with popen(), reads up to (a3 - 1)
 * bytes of the command's standard output into the caller-supplied buffer a2,
 * NUL-terminates the result, closes the pipe, strips a single trailing
 * newline, and returns 0 -- or, when popen() fails, stores 0 in *a2 and
 * returns -1.
 *
 * popen(), pclose(), fgetc() and strlen() are external C-library imports in
 * the firmware.  popen in particular has no recoverable body: the exporter
 * emitted it as `.extern popen` and its decompilation returned None.  It is
 * therefore used through the standard headers exactly as the firmware links
 * it; it is deliberately NOT replaced by a stub, so the sink stays real.
 */

#include <stdio.h>
#include <string.h>

/*
 * __fgetc_unlocked is an internal C-library entry point that the firmware
 * calls directly (import 0x43ae5c).  It is not declared by <stdio.h>.  The
 * single-threaded firmware uses it as an unlocked fgetc(); this
 * reconstruction provides the equivalent observable behavior by delegating
 * to the public fgetc() API.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_fe8f48a92428/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int __fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}

/*
 * FILE object layout as accessed by the firmware.  The offsets are taken from
 * the disassembly of sub_414330:
 *
 *     lw  $v0, 0x34($s1)   -> _chain          (0x34)
 *     lw  $v0, 0x10($s1)   -> _IO_write_base  (0x10)
 *     lw  $a0, 0x18($s1)   -> _IO_write_end   (0x18)
 *
 * Only the fields touched on this path are modelled; the explicit padding
 * preserves the firmware's real field offsets so the buffered-read fast path
 * keeps its original behavior.
 */
struct fw_io_file
{
  unsigned char  _reserved_00[0x10];        /* 0x00 */
  unsigned char *_IO_write_base;            /* 0x10 */
  unsigned char *_reserved_14;              /* 0x14 */
  unsigned char *_IO_write_end;             /* 0x18 */
  unsigned char  _reserved_1c[0x34 - 0x1c]; /* 0x1c */
  void          *_chain;                    /* 0x34 */
};

#define FW_FILE(p) ((struct fw_io_file *)(p))

/* Decompiler helper: the low byte of the operand. */
#define LOBYTE(x) (*(unsigned char *)&(x))

int sub_414330(const char *a1, char *a2, int a3)
{
  FILE *v4;            /* $s1 */
  unsigned int i;      /* $s2 */
  int ch;              /* $v0 -- byte read from the pipe (EOF == -1) */
  unsigned char *rd;   /* $v0 -- read cursor inside the FILE buffer */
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
  for ( i = 0; i < (unsigned int)(a3 - 1); ++i )
  {
    if ( FW_FILE(v4)->_chain )
    {
      rd = FW_FILE(v4)->_IO_write_base;
      v7 = (char *)(rd + 1);
      if ( rd < FW_FILE(v4)->_IO_write_end )
      {
        ch = *rd;
        FW_FILE(v4)->_IO_write_base = (unsigned char *)v7;
        goto LABEL_9;
      }
      ch = __fgetc_unlocked(v4);
    }
    else
    {
      ch = fgetc(v4);
    }
    if ( ch == -1 )
      break;
LABEL_9:
    v8 = &a2[i];
    *v8 = (char)ch;
  }
  a2[i] = 0;
  pclose(v4);
  v9 = &a2[strlen(a2) - 1];
  result = 0;
  if ( *v9 == 10 )
    *v9 = 0;
  return result;
}
