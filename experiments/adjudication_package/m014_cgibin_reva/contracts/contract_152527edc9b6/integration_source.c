/*
 * Reconstruction of sub_4149D4 @ 0x4149d4.
 *
 * Source-to-sink path:
 *   a1 (command string, attacker controlled) -> popen(a1, "r")
 *   -> read command output -> write to a2 (output buffer / FILE).
 *
 * The sink `popen` is an externally-provided libc symbol
 * (disassembly export for 0x43c17c is literally: ".extern popen").
 * It is therefore NOT re-implemented here: re-implementing or stubbing it
 * would replace real shell execution.  The real libc popen/pclose are used
 * so the sink remains true /bin/sh -c "a1" execution.
 */

#include <stdio.h>
#include <stdint.h>

/* IDA export-type spellings used by the decompiler output. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_152527edc9b6/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef __FASTCALL_DEFINED
#define __FASTCALL_DEFINED
#define __fastcall
#endif

typedef unsigned char _BYTE;
typedef unsigned int  _DWORD;

/* Real shell-execution sink, resolved to libc at link time. */
extern FILE *sink_hook_popen(const char *command, const char *type);
extern int pclose(FILE *stream);

/*
 * Internal stdio entry points referenced by the disassembly
 * (0x414AA4 la __fgetc_unlocked / 0x414A50 la __fputc_unlocked).
 * MIPS call evidence: __fgetc_unlocked($a0 = stream),
 * __fputc_unlocked($a0 = c, $a1 = stream).
 */
/*
 * Host libc does not export the firmware's unlocked stdio primitives
 * (GLIBC_PRIVATE-style __fgetc_unlocked / __fputc_unlocked), so provide
 * link-compatible bodies.  For the single-threaded CGI process the locked
 * and unlocked primitives are equivalent; delegate to fgetc/fputc so the
 * stream state is updated by the real libc implementation.
 */
int __fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}

int __fputc_unlocked(int c, FILE *stream)
{
  return fputc(c, stream);
}

int __fastcall sub_4149D4(const char *a1, _DWORD *a2)
{
  FILE *v3; // $v0
  int v4; // $v1
  FILE *v5; // $s0
  _BYTE *v6; // $v1
  char *IO_write_base; // $v0
  char *v8; // $v1
  int v9; // $v0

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
          v9 = (unsigned char)*IO_write_base;
          v5->_IO_write_base = v8;
          goto LABEL_3;
        }
        v9 = __fgetc_unlocked(v5);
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
        if ( (uintptr_t)v6 >= (uintptr_t)a2[7] )
        {
          __fputc_unlocked(v9, (FILE *)a2);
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
