/*
 * Reconstruction of sub_415EA0 (0x415EA0) -> popen sink
 * contract: contract_4d6f2e955c2d
 *
 * Source-to-sink: the variadic format string (a3) together with its
 * variadic arguments is rendered into the local buffer `sa` by vsnprintf();
 * `sa` is then handed to popen() as the command to execute. That command
 * string construction is the source-to-sink dataflow and is preserved
 * verbatim.
 *
 * popen() is an external C library import in the target (disassembly shows
 * `.extern popen`, no in-binary body), so it is provided by <stdio.h>; the
 * sink endpoint remains reachable through the call below.
 */

#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* LOBYTE() as emitted by the decompiler: low byte of an lvalue. */
#define LOBYTE(x) (*(unsigned char *)&(x))

/*
 * Leading layout of the C library FILE stream object referenced by the
 * reconstructed read loop (`_chain`, `_IO_write_base`, `_IO_write_end`).
 * Accessed through a cast so this file does not depend on any particular
 * C library's internal header exposing these fields.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_4d6f2e955c2d/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct io_file_layout
{
  int _flags;
  char *_IO_read_ptr;
  char *_IO_read_end;
  char *_IO_read_base;
  char *_IO_write_base;
  char *_IO_write_ptr;
  char *_IO_write_end;
  char *_IO_buf_base;
  char *_IO_buf_end;
  char *_IO_save_base;
  char *_IO_backup_base;
  char *_IO_save_end;
  void *_markers;
  struct io_file_layout *_chain;
  int _fileno;
} io_file_layout;

/* Slow-path byte reader reached when the stream buffer is exhausted. */
extern int _fgetc_unlocked(FILE *);

int sub_415EA0(char *s, int a2, const char *a3, ...)
{
  FILE *v5;             // $s1
  int v6;               // $s2
  int i;                // $s3
  char *IO_write_base;  // $v0
  char *v9;             // $v1
  char *v10;            // $v1
  char *v11;            // $s0
  int result;           // $v0
  io_file_layout *fp;
  char sa[1028];        // [sp+1Ch] [-404h] BYREF
  va_list va;           // [sp+444h] [+24h] BYREF

  va_start(va, a3);
  vsnprintf(sa, 0x400u, a3, va);
  v5 = sink_hook_popen(sa, "r");
  if ( !v5 )
  {
    *s = 0;
    return -1;
  }
  fp = (io_file_layout *)v5;
  v6 = a2 - 1;
  for ( i = 0; i < v6; ++i )
  {
    if ( fp->_chain )
    {
      IO_write_base = fp->_IO_write_base;
      v9 = IO_write_base + 1;
      if ( IO_write_base < fp->_IO_write_end )
      {
        LOBYTE(IO_write_base) = *IO_write_base;
        fp->_IO_write_base = v9;
        goto LABEL_9;
      }
      IO_write_base = (char *)((int (*)(FILE *))_fgetc_unlocked)(v5);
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


/* firmfuzz: reconstructed bodies backfilled from cache for: _fgetc_unlocked */
int _fgetc_unlocked(FILE *stream)
{
    return fgetc_unlocked(stream);
}
