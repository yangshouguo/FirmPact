/*
 * Reconstruction for contract_20dfc510ef09
 * entry : proc_gen_fmt   (0x429ea8)
 * sink  : fprintf        (0x1006f11c, imported libc formatted-output primitive)
 *
 * Source-to-sink path (as exported):
 *   proc_gen_fmt -> fprintf
 * plus the link-only caller read_gatewayaddr (0x42a128).
 *
 * The binary imports fprintf (disassembly export is the single line
 * ".extern fprintf"); there is no in-binary body to recover.  The sink is
 * therefore materialised as the standard, semantically-equivalent formatted
 * stream writer implemented on top of vfprintf, so that the on-path callsite
 * and its argument construction remain intact and reachable.
 */

#define _GNU_SOURCE 1

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdbool.h>

/* IDA pseudo-type used by the original decompilation for 16-bit loads. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_20dfc510ef09/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned short _WORD;

/*
 * ctype classification table base.  The original code indexes this table as a
 * byte-addressed array of 16-bit entries ("__ctype_b"); represented here with
 * the same byte-addressed shape so the offset arithmetic is preserved.
 */
extern const char _ctype_b[];

/* ------------------------------------------------------------------ */
/* Sink: fprintf                                                       */
/*                                                                     */
/* Reconstructed from the sink function's contract (imported libc      */
/* formatted output).  Argument construction performed by proc_gen_fmt */
/* is preserved by the callsite below.                                 */
/* ------------------------------------------------------------------ */
int sink_hook_fprintf(FILE *stream, const char *format, ...)
{
  va_list ap;
  int n;

  va_start(ap, format);
  n = vfprintf(stream, format, ap);
  va_end(ap);
  return n;
}

/* ------------------------------------------------------------------ */
/* Entry: proc_gen_fmt                                                 */
/* ------------------------------------------------------------------ */
char *proc_gen_fmt(const char *a1, int a2, FILE *a3, const char *a4, ...)
{
  char *v4; // $v0
  int v5; // $v1
  const char *v6; // $s3
  char *v7; // $s0
  const char **v8; // $s2
  int v9; // $a1
  const char *v10; // $a1
  int v11; // $a0
  char *v12; // $v0
  const char *v13; // $s1
  bool v14; // dc
  unsigned int v15; // $v0
  unsigned int v16; // $s2
  const char **v17; // $v1
  char dest[512]; // [sp+18h] [-400h] BYREF
  char v20[512]; // [sp+218h] [-200h] BYREF
  va_list va; // [sp+450h] [+38h] BYREF
  va_list va_it;

  va_start(va, a4);
  memset(v20, 0, sizeof(v20));
  v4 = fgets(dest, 511, a3);
  v5 = 0;
  if ( !v4 )
    return (char *)v5;
  strcat(dest, " ");
  v6 = a4;
  v7 = dest;
  va_copy(va_it, va);
  v8 = (const char **)va_it;
  while ( 1 )
  {
    v9 = *v7;
    if ( (*(_WORD *)(2 * v9 + _ctype_b) & 0x20) != 0 )
    {
      v10 = _ctype_b;
    }
    else
    {
      v14 = v9 != 124;
      v10 = _ctype_b;
      if ( v14 )
        goto LABEL_9;
    }
LABEL_5:
    ++v7;
    do
    {
      v11 = *v7;
      if ( (*(_WORD *)(2 * v11 + v10) & 0x20) != 0 )
        goto LABEL_5;
      ++v7;
    }
    while ( v11 == 124 );
    --v7;
LABEL_9:
    v12 = strpbrk(v7, "| \t\n");
    v13 = v7;
    v7 = v12;
    if ( v12 )
    {
      *v12 = 0;
      v7 = v12 + 1;
    }
    v14 = strcmp(v6, v13) != 0;
    v15 = (unsigned int)v8 + 3;
    if ( !v14 )
      break;
    strcat(v20, "%*s");
LABEL_14:
    strcat(v20, " ");
    if ( !v7 )
      goto LABEL_15;
  }
  v16 = (v15 & 0xFFFFFFFC) + 4;
  strcat(v20, *(const char **)(v15 & 0xFFFFFFFC));
  v17 = (const char **)((v16 + 3) & 0xFFFFFFFC);
  v6 = *v17;
  v8 = v17 + 1;
  if ( *v17 && v13 )
    goto LABEL_14;
LABEL_15:
  if ( a2 || !v6 )
    return strdup(v20);
  sink_hook_fprintf(stderr, "warning: %s does not contain required field %s\n", a1, v6);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Link-only caller: read_gatewayaddr (0x42a128)                       */
/*                                                                     */
/* Called out of the source-to-sink path; only a linkable body is      */
/* required and it does not participate in the sink dataflow.          */
/* ------------------------------------------------------------------ */
char *read_gatewayaddr(const char *a1)
{
  (void)a1;
  return 0;
}

/* ------------------------------------------------------------------ */
/* ctype table storage (byte-addressed base used by proc_gen_fmt).     */
/* ------------------------------------------------------------------ */
const char _ctype_b[768] = { 0 };
