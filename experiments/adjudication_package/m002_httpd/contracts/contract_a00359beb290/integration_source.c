/*
 * Reconstructed source-to-sink path.
 * contract: contract_a00359beb290
 * entry:    sub_41BCE4 (0x41bce4)
 * sink:     vsnprintf (0x436ccc, libc extern)
 *
 * Dataflow: the caller-controlled format string a3 is expanded with the
 * variadic argument list into the stack buffer `sa` by vsnprintf; the
 * rendered command line is then executed by popen(sa, "r"); the child's
 * stdout is drained into the caller-supplied buffer `s`.
 *
 * The libc endpoints (vsnprintf, popen, pclose, fgetc, strlen and the
 * unlocked fgetc helper) are resolved against the C library and are made
 * visible through the standard headers below. The target's stdio FILE
 * object exposes the _lock / _IO_write_base / _IO_write_end fields that the
 * inlined fgetc fast path in sub_41BCE4 operates on.
 */

#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/*
 * Unlocked fgetc helper used by the inlined fast path.
 *
 * Reconstructed body: read the next character (as unsigned char promoted to
 * int) from the stream without taking the stream lock, returning EOF (-1) on
 * end-of-file, error, or a null stream. This is the slow/refill path taken
 * when the inline buffered fast path in sub_41BCE4 has exhausted the current
 * buffer; it preserves the one-character-per-iteration data flow of the
 * popen() child stdout drain.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_a00359beb290/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int _fgetc_unlocked(FILE *fp)
{
  int ch;

  if (fp == 0)
    return -1;

  if (fp->_IO_read_ptr < fp->_IO_read_end)
  {
    ch = *(unsigned char *)fp->_IO_read_ptr++;
    return ch;
  }

  return fgetc(fp);
}

int sub_41BCE4(char *s, int a2, const char *a3, ...)
{
  FILE *v5; // $s0
  int v6; // $s3
  int i; // $s1
  char *IO_write_base; // $v1
  char *v9; // $a0
  char v10; // $v1
  int v11; // $v0
  char *v12; // $a0
  int v13; // $a1
  char sa[1028]; // [sp+1Ch] [-404h] BYREF
  va_list arg; // [sp+444h] [+24h] BYREF

  va_start(arg, a3);
  vsnprintf(sa, 0x400u, a3, arg);
  v5 = sink_hook_popen(sa, "r");
  if ( !v5 )
  {
    *s = 0;
    return -1;
  }
  v6 = a2 - 1;
  for ( i = 0; i < v6; ++i )
  {
    if ( v5->_lock )
    {
      IO_write_base = v5->_IO_write_base;
      v9 = IO_write_base + 1;
      if ( IO_write_base < v5->_IO_write_end )
      {
        v10 = *IO_write_base;
        v5->_IO_write_base = v9;
        goto LABEL_9;
      }
      v11 = _fgetc_unlocked(v5);
    }
    else
    {
      v11 = fgetc(v5);
    }
    v10 = v11;
    if ( v11 == -1 )
      break;
LABEL_9:
    s[i] = v10;
  }
  s[i] = 0;
  pclose(v5);
  v12 = &s[strlen(s) - 1];
  v13 = 0;
  if ( *v12 == 10 )
    *v12 = 0;
  return v13;
}
