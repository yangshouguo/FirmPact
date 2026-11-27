/*
 * Reconstruction for contract_f749121c00b8
 * entry: sub_41D93C (0x41d93c)   sink: vsnprintf (0x436ccc)
 *
 * Source-to-sink path:
 *   sub_41D93C -> vsnprintf(sa, 0x400, a3, arg)      [sink]
 *   sub_41D93C -> popen(sa, "r")                     [command execution of the
 *                                                     attacker-influenced format]
 *
 * vsnprintf (0x436ccc), popen, fgetc, pclose, strlen and __fgetc_unlocked are
 * imported libc symbols in this image.  Their export artifacts carry no body
 * (the vsnprintf disassembly is literally `.extern vsnprintf`), so the faithful
 * reconstruction is to call the real imports rather than fabricate a body.
 * vsnprintf and popen are therefore declared through the standard headers below,
 * not stubbed.
 */

#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/*
 * FILE layout used by this image at the accessed offsets (recovered from
 * 0x41d93c assembly):
 *   +0x10  read cursor        (lw 0x10($s0))
 *   +0x18  read buffer end    (lw 0x18($s0); sltu cursor, end)
 *   +0x48  lock               (lw 0x48($s0); beqz -> unlocked fallback)
 * Only the fields the path reads are modelled; intervening bytes are padding so
 * the offsets match the firmware exactly.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_f749121c00b8/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct file_compat {
    unsigned char  _pad00[0x10];
    unsigned char *_IO_write_base;   /* +0x10 */
    unsigned char *_IO_write_end;    /* +0x18 */
    unsigned char  _pad20[0x48 - 0x20];
    void          *_lock;            /* +0x48 */
} file_compat;

/*
 * __fgetc_unlocked (0x436d5c): the export artifact is `.extern
 * __fgetc_unlocked` (decompile returned None), i.e. an imported getc-unlocked
 * symbol.  The caller only reaches it on the slow path: FILE->_IO_write_base
 * >= FILE->_IO_write_end (the inlined buffer fast path already handled the
 * buffered case).  Reconstructed over the same FILE layout the caller uses:
 * consume a buffered byte when one is available, otherwise report EOF (-1).
 */
int __fgetc_unlocked(FILE *stream)
{
    file_compat *fp = (file_compat *)stream;
    if (fp->_IO_write_base < fp->_IO_write_end)
        return (unsigned char)*fp->_IO_write_base++;
    return -1;
}

int sub_41D93C(char *s, int a2, const char *a3, ...)
{
  FILE *v5;                     /* $s0 */
  file_compat *v5c;             /* typed view of the FILE read/lock fields */
  int v6;                       /* $s2 */
  int i;                        /* $s1 */
  unsigned char *IO_write_base; /* $v1 */
  int v9;                       /* $a0 */
  char *v10;                    /* $a0 */
  int v11;                      /* $a1 */
  char sa[1024];                /* [sp+18h] BYREF */
  va_list v14;                  /* [sp+418h] */
  va_list arg;                  /* [sp+444h] BYREF */

  va_start(arg, a3);
  va_copy(v14, arg);
  vsnprintf(sa, 0x400u, a3, arg);
  v5 = sink_hook_popen(sa, "r");
  if ( v5 )
  {
    v5c = (file_compat *)v5;
    v6 = a2 - 1;
    for ( i = 0; i < v6; s[i++] = v9 )
    {
      if ( v5c->_lock )
      {
        IO_write_base = v5c->_IO_write_base;
        if ( IO_write_base >= v5c->_IO_write_end )
        {
          v9 = __fgetc_unlocked(v5);
        }
        else
        {
          v9 = (unsigned char)*IO_write_base;
          v5c->_IO_write_base = IO_write_base + 1;
        }
      }
      else
      {
        v9 = fgetc(v5);
      }
      if ( v9 == -1 )
        break;
    }
    s[i] = 0;
    pclose(v5);
    v10 = &s[strlen(s) - 1];
    v11 = 0;
    if ( *v10 == 10 )
      *v10 = 0;
  }
  else
  {
    *s = 0;
    return -1;
  }
  return v11;
}
