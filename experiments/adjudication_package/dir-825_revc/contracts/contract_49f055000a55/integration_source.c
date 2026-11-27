/*
 * func-name: bitset_init
 * func-address: 0x424ad4
 * contract: contract_49f055000a55
 * entry function of the reconstructed source-to-sink path (sink: calloc).
 */
#include "recon_compat.h"

_DWORD *__fastcall bitset_init(int a1)
{
  _DWORD *v2; // $s0
  void *v3; // $v0

  v2 = malloc(8u);
  if ( !v2 )
    _assert("set", "bitset.c", 26, "bitset_init");
  v3 = calloc((unsigned int)(a1 + 31) >> 5, 4u);
  v2[1] = a1;
  *v2 = (_DWORD)(size_t)v3;
  if ( !v3 )
    _assert("set->bits", "bitset.c", 31, "bitset_init");
  return v2;
}
