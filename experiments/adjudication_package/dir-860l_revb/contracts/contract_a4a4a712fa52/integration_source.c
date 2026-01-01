/*
 * Source-to-sink reconstruction
 * -------------------------------------------------------------------------
 * Contract : contract_a4a4a712fa52
 * Entry    : sub_425220            (0x425220, must_preserve = true)
 * Sink     : popen                 (0x44c530, libc ".extern", must_preserve = true)
 *
 * Reconstructed from IDA decompile (425220.c) cross-checked against the
 * disassembly (425220.asm).  Semantics preserved:
 *   - the variadic format argument a3 is consumed together with the recovered
 *     va_list by vsnprintf into the fixed 1024-byte stack buffer v9;
 *     va_start/va_copy over the entry's '...' surface are retained and the
 *     original va_list is passed to vsnprintf;
 *   - v9 (the constructed command string) is the sink argument handed to
 *     popen(v9, "r");
 *   - the returned stream is drained byte-by-byte into caller buffer a1 for up
 *     to a2-1 bytes using the inlined stdio fast path
 *     (v8[13] gate -> v8[4]/v8[6] buffered read else _fgetc_unlocked /
 *     fgetc), always null-terminated at a1[i];
 *   - pclose, strlen, and the trailing-newline (0x0a) strip are preserved, and
 *     0 / -1 are returned on the success / popen-failure paths respectively.
 *
 * The sink endpoint popen(0x44c530) is exported by the firmware image only as
 * ".extern popen" (decompile returned none / no body exists to reconstruct).
 * It is declared as the external libc symbol so that the sink call remains
 * reachable; no body is invented for it.
 */

#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_a4a4a712fa52/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned char _BYTE;
typedef unsigned int _DWORD;

/* uClibc/glibc internal unlocked getc symbol referenced by the firmware;
 * declared here so the reconstructed call site compiles with an explicit
 * prototype (the host libc prototype is not necessarily visible). */
extern int _fgetc_unlocked(FILE *__stream);

int sub_425220(_BYTE *a1, int a2, int a3, ...)
{
  unsigned char *v3;   /* $v1 */
  int v4;              /* $v0 */
  int i;               /* [sp+18h] */
  int v7;              /* [sp+18h] */
  _DWORD *v8;          /* [sp+1Ch] */
  _BYTE v9[1024];      /* [sp+28h] BYREF */
  va_list v10;         /* [sp+428h] */
  va_list va;          /* [sp+444h] BYREF */

  va_start(va, a3);
  va_copy(v10, va);
  vsnprintf((char *)v9, 1024, (const char *)a3, va);

  v8 = (_DWORD *)sink_hook_popen((const char *)v9, "r");
  if (v8)
  {
    for (i = 0; i < a2 - 1; ++i)
    {
      if (v8[13])
      {
        if (v8[4] >= v8[6])
        {
          v4 = _fgetc_unlocked((FILE *)v8);
        }
        else
        {
          v3 = (unsigned char *)v8[4];
          v4 = *v3;
          v8[4] = (_DWORD)(v3 + 1);
        }
      }
      else
      {
        v4 = fgetc((FILE *)v8);
      }
      if (v4 == -1)
        break;
      a1[i] = (_BYTE)v4;
    }
    a1[i] = 0;
    pclose((FILE *)v8);
    v7 = (int)strlen((const char *)a1);
    if (a1[v7 - 1] == 10)
      a1[v7 - 1] = 0;
    return 0;
  }
  else
  {
    *a1 = 0;
    return -1;
  }
}


/* firmfuzz: reconstructed bodies backfilled from cache for: _fgetc_unlocked */
int _fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}
