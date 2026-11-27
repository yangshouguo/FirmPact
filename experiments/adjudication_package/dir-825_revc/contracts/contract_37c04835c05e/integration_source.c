/*
 * Reconstruction of the source-to-sink path:
 *   entry : httpauth_keyvalue_buffer_append (0x41a938)
 *   sink  : calloc                        (0x441640, imported libc symbol)
 *
 * The sink `calloc` is an external import in the firmware image
 * (disassembly-fallback records only `.extern calloc`, no body), so it is
 * resolved through its standard C library declaration/definition rather
 * than reimplemented. All other callees (malloc, realloc, strdup) are
 * likewise the standard library routines used by the original code.
 */

#include <stdlib.h>
#include <string.h>

/* 0x41a938 : httpauth_keyvalue_buffer_append
 *
 * a1[0] : pointer to array of element pointers
 * a1[1] : current element count
 * a1[2] : capacity (element slots)
 * Each element is a 12-byte record: { key, val, flags }
 *
 * Returns 0 on success. Sink callsites are the two calloc(1, 12) loops that
 * materialize the element records for the append operation.
 */
int httpauth_keyvalue_buffer_append(char **a1, const char *a2, const char *a3, int a4)
{
  char *v4;          // $v0
  unsigned int v9;   // $s1
  char *v10;         // $a1
  char **v11;        // $s0
  char *v12;         // $v0
  int *v13;          // $a1
  int v14;           // $s0
  char *v15;         // $v0
  char *v16;         // $a0
  char *v17;         // $v1
  int v18;           // $a1
  char *v20;         // $v0
  char *v21;         // $v1
  int v22;           // $s1
  void *v23;         // $v0
  char *v24;         // $s0
  int v25;           // $dc
  char *v26;         // $a0
  char *v27;         // $v0
  int v28;           // $s2
  char *v29;         // $s0
  void *v30;         // $v0
  int v31;           // $v1

  v4 = a1[2];
  if ( v4 )
  {
    v9 = (unsigned int)a1[1];
    v10 = (char *)(v9 + 4);
    if ( v4 == (char *)v9 )
    {
      v26 = *a1;
      a1[2] = v10;
      v27 = (char *)realloc(v26, 4 * (unsigned int)v10);
      v9 = (unsigned int)a1[1];
      v25 = v9 >= (unsigned int)a1[2];
      *a1 = v27;
      if ( !v25 )
      {
        v28 = 4 * v9;
        do
        {
          v29 = *a1;
          v30 = calloc(1u, 0xCu);
          v31 = ++v9 < (unsigned int)a1[2];
          *(unsigned int *)&v29[v28] = (unsigned int)v30;
          v28 += 4;
        }
        while ( v31 );
        v9 = (unsigned int)a1[1];
      }
    }
  }
  else
  {
    a1[2] = (char *)4;
    v20 = (char *)malloc(0x10u);
    v21 = a1[2];
    *a1 = v20;
    v22 = 0;
    if ( v21 )
    {
      do
      {
        v24 = &(*a1)[4 * v22];
        v23 = calloc(1u, 0xCu);
        v25 = ++v22 < (unsigned int)a1[2];
        *(unsigned int *)v24 = (unsigned int)v23;
      }
      while ( v25 );
    }
    v9 = (unsigned int)a1[1];
  }
  v11 = *(char ***)&(*a1)[4 * v9];
  v12 = strdup(a2);
  v13 = (int *)&(*a1)[4 * (unsigned int)a1[1]];
  *v11 = v12;
  v14 = *v13;
  v15 = strdup(a3);
  v16 = a1[1];
  v17 = *a1;
  *(unsigned int *)(v14 + 4) = (unsigned int)v15;
  v18 = *(unsigned int *)&v17[4 * (unsigned int)v16];
  a1[1] = v16 + 1;
  *(unsigned int *)(v18 + 8) = (unsigned int)a4;
  return 0;
}
