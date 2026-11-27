/*
 * LLVMFuzzerTestOneInput driver for decompiled entry sub_427AC4.
 *
 * Reconstructed entry signature (source: sub_427AC4.c):
 *   _BYTE *sub_427AC4(_BYTE *a1, int a2, _DWORD *a3);
 *     a1 -> input bytes (read-only use)
 *     a2 -> input byte count (signed 32-bit int)
 *     a3 -> out param receiving the malloc'd output buffer pointer
 *           (32-bit word, matching the original 32-bit firmware shape)
 *
 * Sink: malloc(4 * a2 / 3 + 5). The allocation size is derived directly from
 * the attacker-controlled input length, so the entire libFuzzer testcase is
 * framed as the raw input byte buffer fed to the entry.
 */

#include <stddef.h>
#include <stdint.h>
#include <limits.h>

/* IDA primitive aliases matching the reconstructed source. */
typedef unsigned char _BYTE;
typedef uint32_t _DWORD;

/* Explicit prototype matching the reconstructed definition. */
extern _BYTE *sub_427AC4(_BYTE *a1, int a2, _DWORD *a3);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    _DWORD out_param = 0;
    size_t in_len = size;

    /* The entry's length argument is a signed 32-bit int. Clamp the fuzzer
     * size so the cast is well-defined and the firmware reads no more than
     * the bytes actually provided. */
    if (in_len > (size_t)INT_MAX)
        in_len = (size_t)INT_MAX;

    /* The entry only reads through a1 (it never writes the input buffer),
     * so casting away const here is safe. */
    _BYTE *result = sub_427AC4((_BYTE *)data, (int)in_len, &out_param);

    /* The entry owns the allocated output buffer and returns an internal
     * pointer into it; do not free that pointer from the harness. */
    (void)result;
    (void)out_param;

    return 0;
}
