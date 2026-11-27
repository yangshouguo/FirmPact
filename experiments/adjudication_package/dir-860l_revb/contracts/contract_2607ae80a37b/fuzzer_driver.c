/*
 * libFuzzer harness for firmware entry sub_427F70 (0x427f70).
 *
 * The entry takes a pointer to a 24-byte sobj-like structure whose string
 * buffer pointer lives at word offset 5 (byte offset 20). The firmware caller
 * hands the entry an object with a populated string buffer; the entry trims
 * the string and copies it through sobj_add_string -> strcpy (the recovered
 * sink). Input channel kind is "bytes": the fuzz bytes are delivered verbatim
 * as the NUL-terminated string content.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int _DWORD;

/* entry reconstructed at 0x427f70: int sub_427F70(_DWORD *a1); */
int sub_427F70(_DWORD *a1);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    _DWORD obj[6];
    char  *input;

    /* 24-byte sobj object. The entry only consumes word 5 (the buffer
       pointer); the trim helpers operate on the string itself, and
       sobj_free(a1) only writes fields 2..5. All other words stay zeroed. */
    memset(obj, 0, sizeof(obj));

    /* Attacker-controlled string buffer. Always NUL-terminate. */
    input = (char *)malloc(Size + 1);
    if (input == NULL)
        return 0;

    if (Size != 0)
        memcpy(input, Data, Size);
    input[Size] = '\0';

    /*
     * The firmware data model stores pointers in 32-bit dwords (see
     * sub_42761C: *(a1 + 20) = (_DWORD)malloc(...)). Store the buffer the
     * same way so sub_427F70 / sobj_free(a1) observe a faithful object.
     */
    obj[5] = (_DWORD)(uintptr_t)input;

    (void)sub_427F70(obj);

    /*
     * During the call, sobj_free(a1) frees the original input buffer and the
     * entry then transfers the newly built buffer into obj[5]. On the
     * sobj_new() allocation-failure path the original input buffer is left in
     * obj[5]. Free whichever heap buffer obj[5] now holds to avoid
     * per-iteration leaks (never a double free: the firmware already released
     * the original input on the normal path).
     */
    if (obj[5] != 0)
        free((void *)(uintptr_t)obj[5]);

    return 0;
}
