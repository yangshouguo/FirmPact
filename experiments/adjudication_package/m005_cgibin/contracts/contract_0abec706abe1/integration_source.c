/*
 * Reconstruction of the source-to-sink path in contract_0abec706abe1.
 *
 *   entry : sub_414200 @ 0x414200   (must_preserve: true)
 *   sink  : popen      @ 0x43aeec   (must_preserve: true, library import)
 *
 * ABI (MIPS o32, verified against disassembly/414200.asm):
 *   $a0 = a1  command string handed to popen (source of the sink argument)
 *   $a1 = a2  output buffer
 *   $a2 = a3  buffer capacity
 *
 * Callees on the path (0x43ad58, 0x43ad94, 0x43ae58, 0x43aecc, 0x43aeec)
 * are imported libc symbols (stream read, unlocked read, stream close,
 * length).  fgetc/pclose/strlen are provided by the C library; the internal
 * unlocked-read symbol `_fgetc_unlocked` is not exported from the host libc,
 * so its body is reconstructed in this file.  popen itself is exported as
 * `43AEEC: .extern popen` (disassembly-fallback, decompile returned None);
 * it is an import, so it is declared and left reachable rather than being
 * replaced by an invented body.
 *
 * Control flow, the loop bound (a3 - 1), the buffered/locked read split, the
 * NUL termination, the pclose cleanup, the trailing-newline strip and the
 * cleanup label LABEL_9 are reproduced as in the decompiled original.
 */

#include <stdio.h>
#include <string.h>

/*
 * glibc's internal unlocked single-character read (`_fgetc_unlocked`, the
 * `__fgetc_unlocked` symbol referenced at 0x41428C) is not exported from the
 * host libc, so its body is reconstructed here.  On this single-threaded path
 * its observable behaviour is fgetc() without the stream lock, which the
 * locked libc entry point reproduces for a stream owned by this function.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_0abec706abe1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int _fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}

/* IDA pseudocode primitives, defined for a plain hosted compiler. */
#ifndef __fastcall
#define __fastcall
#endif
#ifndef LOBYTE
#define LOBYTE(x) (*(unsigned char *)&(x))
#endif

/*
 * Internal stdio state touched by the read loop.  Field offsets are taken
 * from the firmware access pattern: _IO_write_base at +0x10,
 * _IO_write_end at +0x18 and _chain at +0x34 (32-bit pointers).  Keeping the
 * offsets identical preserves which byte of the buffered stream the original
 * fast path consumed.
 */
typedef struct _firm_FILE_internal
{
  unsigned char _pad00[0x10];
  unsigned char *_IO_write_base; /* +0x10 */
  unsigned char *_IO_write_ptr;  /* +0x14 (not read on this path) */
  unsigned char *_IO_write_end;  /* +0x18 */
  unsigned char _pad1C[0x34 - 0x1C];
  void *_chain;                  /* +0x34 */
} firm_FILE_internal;

int sub_414200(const char *a1, char *a2, int a3)
{
  FILE *v4; // $s1
  unsigned int i; // $s2
  int c; // $v0 - character read from the stream (EOF == -1)
  firm_FILE_internal *fs; // internal stdio view of v4
  char *v9; // $s0
  int result; // $v0

  v4 = sink_hook_popen(a1, "r");
  if ( !v4 )
  {
    *a2 = 0;
    return -1;
  }
  fs = (firm_FILE_internal *)v4;
  for ( i = 0; i < (unsigned int)(a3 - 1); ++i )
  {
    if ( fs->_chain )
    {
      if ( fs->_IO_write_base < fs->_IO_write_end )
      {
        c = (unsigned char)*fs->_IO_write_base;
        fs->_IO_write_base += 1;
        goto LABEL_9;
      }
      c = _fgetc_unlocked(v4);
    }
    else
    {
      c = fgetc(v4);
    }
    if ( c == -1 )
      break;
LABEL_9:
    a2[i] = (char)c;
  }
  a2[i] = 0;
  pclose(v4);
  v9 = &a2[strlen(a2) - 1];
  result = 0;
  if ( *v9 == 10 )
    *v9 = 0;
  return result;
}
