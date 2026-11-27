/*
 * Reconstruction of sub_415FD0 (0x415FD0).
 *
 * Source-to-sink path: sub_415FD0 -> popen (0x43AEF0, sink "popen").
 *
 * The entry function formats its variadic arguments into a stack buffer and
 * feeds the resulting command string directly to popen(., "r"), then reads up
 * to (a2 - 1) bytes of the child's output into the caller-supplied buffer `s`.
 *
 * The sink `popen` (0x43AEF0) is an imported libc symbol (disassembly reports
 * ".extern popen", decompile returned None). It is therefore provided by the C
 * library through <stdio.h> so that the genuine sink remains reachable; it is
 * intentionally not replaced by a stub.
 */

#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* Internal fast-path getc used by the firmware's libc (see call at 0x416084). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_5f5dca24f5e9/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
extern int _fgetc_unlocked(FILE *);

#define LOBYTE(x) (*((unsigned char *)&(x)))

int sub_415FD0(char *s, int a2, const char *a3, ...)
{
  FILE *v5; // $s1
  int v6; // $s2
  int i; // $s3
  char *IO_write_base; // $v0
  char *v9; // $v1
  char *v10; // $v1
  char *v11; // $s0
  int result; // $v0
  char sa[1028]; // [sp+1Ch] [-404h] BYREF
  va_list va; // [sp+444h] [+24h] BYREF

  va_start(va, a3);
  vsnprintf(sa, 0x400u, a3, va);
  v5 = sink_hook_popen(sa, "r");
  if ( !v5 )
  {
    *s = 0;
    return -1;
  }
  v6 = a2 - 1;
  for ( i = 0; i < v6; ++i )
  {
    if ( v5->_chain )
    {
      IO_write_base = v5->_IO_write_base;
      v9 = IO_write_base + 1;
      if ( IO_write_base < v5->_IO_write_end )
      {
        LOBYTE(IO_write_base) = *IO_write_base;
        v5->_IO_write_base = v9;
        goto LABEL_9;
      }
      IO_write_base = (char *)(int)_fgetc_unlocked(v5);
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
  int c;

  if ( stream->_IO_read_ptr < stream->_IO_read_end )
  {
    c = (unsigned char)*stream->_IO_read_ptr;
    stream->_IO_read_ptr++;
    return c;
  }
  return -1;
}
