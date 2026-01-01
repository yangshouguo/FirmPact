/*
 * array_get_element  @ 0x42125c
 * Reconstructed from IDA decompile (42125C.c).
 * callers: 0x414ebc (check_dws_cookie) + others
 * callees: 0x421124 (sub_421124), strlen (libc)
 *
 * Taint-closure callee: looks up the "Cookie" header element by name.
 * Faithfully reconstructed.
 */
#define _GNU_SOURCE
#include <string.h>

typedef unsigned int _DWORD;

/* defined in sub_421124.c */
int sub_421124(_DWORD *a1, char *a2, unsigned int a3, int *a4);

int array_get_element(_DWORD *a1, char *a2)
{
  size_t v3;              // $v0
  int v5;                 // $a0
  int v6;                 // $v1

  v3 = strlen(a2);
  v5 = sub_421124(a1, a2, v3 + 1, 0);
  v6 = 0;
  if ( v5 != -1 )
    return *(_DWORD *)(*a1 + 4 * v5);
  return v6;
}
