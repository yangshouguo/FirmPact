/*
 * Reconstructed source for the source-to-sink path:
 *   entry : sub_4316E8            (0x4316E8)
 *   sink  : fopen                 (0x44ED2C)  -> external libc import
 *
 * sub_4316E8:
 *   - initialises the 1-byte read scratch (v7) and clears the first byte of
 *     the caller-supplied output buffer (a2).
 *   - opens the file named by a1 in read-only mode via fopen(a1, "r").
 *   - on fopen failure it reports the failing name to stderr with fprintf and
 *     returns that call's result.
 *   - otherwise it drains the stream: while !feof(stream) it freads one byte
 *     into the scratch and stores that byte at a2[v5++]; then it clears
 *     a2[v5 - 2] and returns fclose(stream).
 *
 * fopen is an external symbol (IDA export "disassembly-fallback",
 * fallback-reason "decompile returned None"); it has no decompilable body in
 * this firmware image and is supplied by libc. It is referenced through the
 * standard header, and both its call site and its arguments (the filename a1
 * and the mode string "r") are preserved exactly.
 */

#include <stdio.h>

/* Format string used on the fopen-failure path (IDA: unk_43AFB4). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_954c2c32beb9/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
static const char unk_43AFB4[] = "Read file error:%s!\n";

int sub_4316E8(const char *a1, unsigned char *a2)
{
  FILE *v4;            /* $s1 : stream, or NULL on the fopen-failure path */
  int v5;              /* $s0 : output index / byte counter */
  unsigned short v7[6]; /* [sp+18h] [-Ch] BYREF : one-byte read scratch */

  v7[0] = 0;
  *a2 = 0;
  v4 = sink_hook_fopen(a1, "r");
  if ( !v4 )
    return fprintf(stderr, unk_43AFB4, a1);
  v5 = 0;
  while ( !feof(v4) )
  {
    fread(v7, 1, 1, v4);
    a2[v5++] = (unsigned char)v7[0];
  }
  a2[v5 - 2] = 0;
  return fclose(v4);
}
