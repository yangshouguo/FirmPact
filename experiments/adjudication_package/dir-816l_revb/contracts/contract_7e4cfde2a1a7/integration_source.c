/*
 * Reconstruction of the bounded source-to-sink path.
 *
 *   func-name : sub_414334
 *   func-addr : 0x414334
 *   sink      : popen  @ 0x43aeec
 *
 * The caller supplied command string `a1` is propagated unchanged into
 * popen(a1, "r").  The child process' output stream is then drained one
 * byte at a time and forwarded, byte by byte, to the caller supplied
 * buffer context `a2`.
 *
 * ABI note: the fputc()/_fputc_unlocked() calls receive the buffer
 * context `a2` in $a1.  This argument is elided in the decompiler text
 * but is set by `move $a1, $s1` in the call delay slot at 0x4143C4
 * (and reaches the fputc tail via the delay slot `move $a0, $v0` at
 * 0x414388).  It is recovered here so the sink-adjacent data flow is
 * preserved.
 */

#define _GNU_SOURCE 1
#include <stdio.h>
#include <stdint.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_7e4cfde2a1a7/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int  _DWORD;
typedef unsigned char _BYTE;

/* Internal unlocked stdio entry points, not exposed by <stdio.h>. */
extern int _fgetc_unlocked(FILE *stream);
extern int _fputc_unlocked(int c, FILE *stream);

int sub_414334(const char *a1, _DWORD *a2)
{
  FILE *v3;             /* $v0 */
  int v4;               /* $v1 */
  FILE *v5;             /* $s0 */
  _BYTE *v6;            /* $v1 */
  char *IO_write_base;  /* $v0 */
  char *v8;             /* $v1 */
  int v9;               /* $v0 */

  v3 = sink_hook_popen(a1, "r");
  v4 = -1;
  v5 = v3;
  if ( v3 )
  {
    while ( 1 )
    {
      if ( v5->_chain )
      {
        IO_write_base = v5->_IO_write_base;
        v8 = IO_write_base + 1;
        if ( IO_write_base < v5->_IO_write_end )
        {
          v9 = (_BYTE)*IO_write_base;
          v5->_IO_write_base = v8;
          goto LABEL_3;
        }
        v9 = _fgetc_unlocked(v5);
      }
      else
      {
        v9 = fgetc(v5);
      }
      if ( v9 == -1 )
      {
        pclose(v5);
        return 0;
      }
LABEL_3:
      if ( a2[13] )
      {
        v6 = (_BYTE *)(uintptr_t)a2[4];
        if ( (_DWORD)(uintptr_t)v6 >= a2[7] )
        {
          _fputc_unlocked(v9, (FILE *)a2);
        }
        else
        {
          *v6 = v9;
          a2[4] = (_DWORD)(uintptr_t)(v6 + 1);
        }
      }
      else
      {
        fputc(v9, (FILE *)a2);
      }
    }
  }
  return v4;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: _fgetc_unlocked */
int _fgetc_unlocked(FILE *stream)
{
    return fgetc_unlocked(stream);
}

/* firmfuzz: reconstructed body backfilled for: _fputc_unlocked */
int _fputc_unlocked(int c, FILE *stream)
{
    return fputc_unlocked(c, stream);
}
