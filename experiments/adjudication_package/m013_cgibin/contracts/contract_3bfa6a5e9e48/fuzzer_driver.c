/*
 * sub_4164C0_fuzzer.c
 *
 * libFuzzer driver for reconstructed entry sub_4164C0 (0x4164c0).
 *
 * Contract : contract_3bfa6a5e9e48
 * Sink     : strcpy (memory_corruption)
 * Path     : sub_4164C0 -> sobj_add_string -> strcpy
 *
 * The reconstructed entry is MIPS o32: `int sub_4164C0(int a1)` receives the
 * caller's $a0 register, which holds a pointer to a 24-byte sobj-shaped
 * request object. The attacker-controlled bytes are the NUL-terminated string
 * stored in the buffer referenced by the object's field at offset 20. Every
 * other field is a structural pointer/counter that must stay valid, so only
 * the string contents are fuzzed.
 *
 * Seed ABI (raw bytes): the entire testcase is treated as the attacker-
 * controlled string, copied into a NUL-terminated heap buffer, and installed
 * as the request object's buffer pointer (offset 20).
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "recon.h"

/*
 * sobj object layout (6 x 4-byte words, 24 bytes total):
 *   word[0] : self link (offset  0)
 *   word[1] : self link (offset  4)
 *   word[2] : reserved   (offset  8)
 *   word[3] : capacity   (offset 12)
 *   word[4] : used       (offset 16)
 *   word[5] : buffer ptr (offset 20)
 */

/* Cap the string length so a single testcase cannot drive the realloc
 * growth loop in sobj_add_string unboundedly. */
#define MAX_FUZZ_STRING (1u << 20)

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    _DWORD *obj;
    char   *input;
    size_t  len;

    len = Size;
    if (len > MAX_FUZZ_STRING)
        len = MAX_FUZZ_STRING;

    /* NUL-terminated copy of the attacker-controlled bytes. */
    input = (char *)malloc(len + 1);
    if (!input)
        return 0;
    memcpy(input, Data, len);
    input[len] = '\0';

    /* Build the request object the way the firmware caller does: sobj_new()
     * allocates and initialises a 24-byte object (self-links populated,
     * capacity/used/buffer zeroed), then the buffer pointer is installed. */
    obj = sobj_new();
    if (!obj)
    {
        free(input);
        return 0;
    }
    obj[5] = (_DWORD)(uintptr_t)input;

    /*
     * MIPS o32: $a0 carries the object address in a 32-bit register, which is
     * why the reconstructed entry is declared as `int` (the reconstruction
     * itself performs the same (int)(uintptr_t) register conversions).
     *
     * Inside the entry, sobj_free() frees obj[5] (the input buffer) and then
     * repoints obj[5] at the temporary sobj's heap buffer. obj itself is not
     * released by the entry, so it is freed here afterwards; the repointed
     * buffer is a firmware-logic leak and is intentionally left alone.
     */
    (void)sub_4164C0((int)(uintptr_t)obj);

    free(obj);

    return 0;
}
