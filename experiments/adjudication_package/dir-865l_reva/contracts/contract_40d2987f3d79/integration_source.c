/*
 * Reconstruction of source-to-sink path:
 *   sub_427AC4 (entry, 0x427ac4) -> malloc (sink, 0x44713c)
 *   taint-closure callee: sub_4278E0 (0x4278e0)
 *
 * The firmware reaches malloc through sub_427AC4, a base64-encoder front end
 * that (1) computes an output-buffer size from the input length, (2) allocates
 * that buffer with malloc, (3) fills it via repeated sub_4278E0 (base64 block
 * encoder) calls, and (4) NUL-terminates the encoded output.
 *
 * malloc is referenced by the original image as an external libc symbol
 * (idb: `.extern malloc`); it is bound here through <stdlib.h> rather than
 * reimplemented, preserving the external-symbol shape the firmware itself uses.
 */

#include <stdlib.h>
#include <stdint.h>

/* IDA primitive aliases used by the decompilation. */
typedef unsigned char _BYTE;
typedef uint32_t _DWORD;

/* Base64 alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" */
static const char aAbcdefghijklmn_1[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/*
 * sub_4278E0 @ 0x4278e0
 * Encode up to one 3-byte group of the input into 4 base64 characters.
 *   a1 -> source bytes (must have up to 3 readable bytes)
 *   a2 -> destination (4 writable bytes)
 *   a3 -> number of valid source bytes in this group (1..3); controls '=' padding
 * Returns a2 + 3.
 */
_BYTE *sub_4278E0(_BYTE *a1, _BYTE *a2, int a3)
{
  _BYTE *result; /* $v0 */
  char v4;       /* [sp+10h] */
  char v5;       /* [sp+8h]  */

  *a2 = aAbcdefghijklmn_1[*a1 >> 2];
  a2[1] = aAbcdefghijklmn_1[(16 * (*a1 & 3)) | (a1[1] >> 4)];
  if ( a3 < 2 )
    v5 = 61;
  else
    v5 = aAbcdefghijklmn_1[(4 * (a1[1] & 0xF)) | (a1[2] >> 6)];
  a2[2] = v5;
  if ( a3 < 3 )
    v4 = 61;
  else
    v4 = aAbcdefghijklmn_1[a1[2] & 0x3F];
  result = a2 + 3;
  a2[3] = v4;
  return result;
}

/*
 * sub_427AC4 @ 0x427ac4
 * a1 -> input bytes, a2 -> input length, a3 -> out param receiving the malloc'd
 * output buffer. On success returns the encoded string; on (NULL input or zero
 * length) sets *a3 = 0 and returns 0.
 */
_BYTE *sub_427AC4(_BYTE *a1, int a2, _DWORD *a3)
{
  _BYTE *v4; /* [sp+18h] */
  _BYTE *v5; /* [sp+1Ch] */

  *a3 = (_DWORD)malloc(4 * a2 / 3 + 5);
  v5 = (_BYTE *)*a3;
  v4 = a1;
  if ( a1 && a2 )
  {
    while ( &a1[a2] >= v4 + 3 )
    {
      sub_4278E0(v4, v5, 3);
      v4 += 3;
      v5 += 4;
    }
    if ( &a1[a2] - v4 == 1 )
    {
      sub_4278E0(v4, v5, 1);
      v5 += 4;
    }
    else if ( &a1[a2] - v4 == 2 )
    {
      sub_4278E0(v4, v5, 2);
      v5 += 4;
    }
    *v5 = 0;
    return &v5[-*a3];
  }
  else
  {
    *a3 = 0;
    return 0;
  }
}
