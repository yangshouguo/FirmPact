/*
 * LLVMFuzzerTestOneInput driver for sub_41705C (0x41705C).
 *
 * Contract: contract_55a733dc2e73
 * Entry:    sub_41705C  (URL percent/plus decoder)
 * Sink:     malloc      (via sobj_add_char -> sub_416D64)
 *
 * Input model (bytes channel): the whole fuzz buffer is treated as the
 * NUL-terminated string to decode. The growable object buffer (a2) is
 * reconstructed state, not fuzzed state: it must start zeroed so that
 * capacity/length/data-pointer fields have sane initial values.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int _DWORD;

/* Reconstructed entry point, defined in the phase-03 core source
 * sub_41705C.c. Prototype matches the reconstruction. */
void sub_41705C(char *a1, _DWORD *a2);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    /*
     * NUL-terminated input plus a few zero padding bytes. The decoder
     * performs lookahead reads a1[1]/a1[2] after a '%' byte; the trailing
     * zeros guarantee those reads stay in-bounds even when '%' is the last
     * byte of the testcase.
     */
    size_t cap = Size + 4;
    char *input = (char *)malloc(cap);
    if (!input)
        return 0;
    memset(input, 0, cap);
    if (Size)
        memcpy(input, Data, Size);

    /*
     * Growable object buffer consumed by sobj_add_char / sub_416D64:
     *   obj[3] = capacity
     *   obj[4] = length
     *   obj[5] = data pointer
     * Real stack storage, zeroed before each testcase (reset_before_each).
     */
    _DWORD obj[8];
    memset(obj, 0, sizeof(obj));

    sub_41705C(input, obj);

    /* Release the dynamic data buffer allocated by the decoder. */
    free((void *)obj[5]);

    free(input);
    return 0;
}
