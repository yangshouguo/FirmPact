/*
 * libFuzzer harness for decompiled entry: bitset_init
 * contract: contract_49f055000a55
 * sink: calloc (allocation site) -> resource_exhaustion / memory_corruption monitor
 *
 * Entry binding (runtime_api_contract): single_integer
 *   _DWORD *__fastcall bitset_init(int a1);
 *   provided invocation: bitset_init(0);
 *
 * Testcase framing (seed ABI): the integer argument is read from the first
 * four bytes of the fuzz input, little-endian, zero-padded when Size < 4.
 */
#include <stddef.h>
#include <stdint.h>

typedef unsigned int _DWORD;

#ifndef __fastcall
#define __fastcall
#endif

/* Explicit prototype for the decompiled entry (not declared in recon_compat.h). */
_DWORD *__fastcall bitset_init(int a1);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  uint32_t v = 0;
  size_t   n = Size < 4 ? Size : 4;
  size_t   i;

  for (i = 0; i < n; ++i)
    v |= ((uint32_t)Data[i]) << (8 * i);

  (void)bitset_init((int)v);
  return 0;
}
