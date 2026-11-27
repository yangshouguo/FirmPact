/*
 * Reconstruction of the source-to-sink path: sub_415EA0 -> popen
 *
 *   contract_id : contract_4d6f2e955c2d
 *   entry       : sub_415EA0 (0x415EA0)
 *   sink        : popen (0x43AEEC)
 *
 * Source-to-sink behaviour:
 *   The variadic format string a3 (plus its varargs) is rendered into the
 *   local command buffer `sa` by vsnprintf(), and `sa` is then handed to
 *   popen() as the command -- that is the sink.  Everything after the sink
 *   stays intact as well: at most (a2 - 1) bytes of the process output are
 *   read one byte at a time into `s`, the stream is closed with pclose(),
 *   and a single trailing newline is stripped from `s`.
 *
 * The control flow, data flow, pointer/state updates, cleanup and
 * sink-argument construction below reproduce the original decompilation
 * verbatim, including:
 *   - the EOF/-1 break,
 *   - the inlined unlocked single-byte read fast path (buffered cursor
 *     compare + advance, with the unlocked-getc fallback),
 *   - the LABEL_9 join point that stores the byte into s[i],
 *   - the "popen failed" early-out writing *s = 0 and returning -1,
 *   - s[i] = 0 termination and the trailing-newline removal.
 */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* IDA's LOBYTE() byte-access idiom, defined so that the buffered-read
 * assignment emitted by the decompiler is preserved literally. */
#define LOBYTE(x) (*(unsigned char *)&(x))

/* Partial view of the target libc FILE object used by this path.  The
 * offsets are the ones recovered from the disassembly:
 *   +0x10  read cursor inside the buffered input    (IDA: _IO_write_base)
 *   +0x18  end of the buffered input                (IDA: _IO_write_end)
 *   +0x34  non-zero when the buffered read applies  (IDA: _chain)
 * Only the cursor comparison/advance of the inlined unlocked-read fast path
 * touches this object; all other accesses go through the libc stream API. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_4d6f2e955c2d/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct _IO_FILE_recon
{
  unsigned char _pad_00[0x10];
  char *_IO_write_base; /* +0x10 */
  unsigned char _pad_14[0x04];
  char *_IO_write_end; /* +0x18 */
  unsigned char _pad_1C[0x18];
  void *_chain; /* +0x34 */
} _IO_FILE_recon;

/* Sink decoration point (declared explicitly so the popen() callsite on
 * this path is visible even under strict -std settings). */
extern FILE *sink_hook_popen(const char *command, const char *modes);
extern int pclose(FILE *stream);

/* Target-libc unlocked single-byte read entry used by the fast path.
 * IDA renders this symbol as `_fgetc_unlocked`; the disassembly resolves
 * the call target to `__fgetc_unlocked`.  This reconstruction supplies a
 * real definition: for this single-threaded path the lockless read is
 * observably identical to fgetc(). */
int __fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wint-to-pointer-cast"
#pragma clang diagnostic ignored "-Wpointer-to-int-cast"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wint-to-pointer-cast"
#pragma GCC diagnostic ignored "-Wpointer-to-int-cast"
#endif

int sub_415EA0(char *s, int a2, const char *a3, ...)
{
  FILE *v5; // $s1
  int v6; // $s2
  int i; // $s3
  char *IO_write_base; // $v0
  char *v9; // $v1
  char *v10; // $v1
  char *v11; // $s0
  int result; // $v0
  _IO_FILE_recon *fr; // buffer view of the popen stream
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
  fr = (_IO_FILE_recon *)v5;
  v6 = a2 - 1;
  for ( i = 0; i < v6; ++i )
  {
    if ( fr->_chain )
    {
      IO_write_base = fr->_IO_write_base;
      v9 = IO_write_base + 1;
      if ( IO_write_base < fr->_IO_write_end )
      {
        LOBYTE(IO_write_base) = *IO_write_base;
        fr->_IO_write_base = v9;
        goto LABEL_9;
      }
      IO_write_base = (char *)__fgetc_unlocked(v5);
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
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
