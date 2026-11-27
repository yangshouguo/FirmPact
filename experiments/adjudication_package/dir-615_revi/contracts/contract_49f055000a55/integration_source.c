/*
 * Reconstruction for contract_49f055000a55
 *
 * Source-to-sink path:
 *   bitset_init (0x422eb4)  -->  calloc (0x43f1b4)   [sink]
 *
 * Reconstructed from the IDA decompilation artifact of bitset_init.
 *
 * External dependencies used by the reconstructed path:
 *   - malloc  (0x43f160) : libc allocator, declared in <stdlib.h>
 *   - calloc  (0x43f1b4) : libc allocator, THE SINK, declared in <stdlib.h>
 *   - _assert (0x43f118) : target-image assertion helper (symbol "__assert")
 *
 * The sink calloc and the malloc helper are genuine image-external symbols
 * (export-type: disassembly-fallback, "decompile returned None"); they have
 * no in-image body to reconstruct, so they are resolved through the libc
 * declarations. Their callsites and argument construction below are
 * preserved exactly as decompiled.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Assertion helper invoked on allocation failure in the target image
 * (symbol 0x43f118, "__assert"; decompile returned None, so the body is
 * reconstructed from the standard target-image __assert semantics: report
 * the failing condition and abort). The 4-argument callsite shape matches
 * the ABI-visible calls used throughout bitset.c. */
void _assert(const char *condition, const char *file, int line,
             const char *function)
{
  fprintf(stderr, "Assertion failed: %s, file %s, line %d, function %s\n",
          condition, file, line, function);
  abort();
}

int *bitset_init(int a1)
{
  int *v2;  /* $s0 : bitset handle { bits pointer, bit count } */
  int *v3;  /* $v0 : result of calloc, stored as the handle's bits pointer */

  v2 = (int *)malloc(8);
  if ( !v2 )
    _assert("set", "bitset.c", 26, "bitset_init");
  v3 = (int *)calloc((unsigned int)(a1 + 31) >> 5, 4);
  v2[1] = a1;
  *v2 = (int)(uintptr_t)v3;
  if ( !v3 )
    _assert("set->bits", "bitset.c", 31, "bitset_init");
  return v2;
}
