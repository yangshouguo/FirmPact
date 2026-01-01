/*
 * libFuzzer harness for firmware entry sub_4293B0 (contract_a8f93df41221).
 *
 * Target: MIPS o32 (32-bit) firmware; the reconstructed core source preserves
 * 32-bit pointer storage (pointers are held in unsigned int / _DWORD). This
 * driver follows the same 32-bit pointer model for the structures it builds.
 *
 * Entry prototype (matches reconstruction):
 *   int sub_4293B0(int a1, int *a2, char a3, char *a4);
 *     a1 : xstream handle (memory-buffer mode)
 *     a2 : token list head (doubly-linked list sentinel)
 *     a3 : single-char delimiter
 *     a4 : delimiter string (NUL-terminated)
 *
 * Testcase byte framing (explicit):
 *   Data[0]                    : a3  (delimiter char)
 *   Data[1]                    : a4_len (0..255, capped to Size-2)
 *   Data[2 .. 2+a4_len-1]      : a4 delimiter string bytes
 *   Data[2+a4_len .. Size-1]   : xstream memory-buffer bytes (raw, may
 *                                 contain NUL bytes)
 *
 * The strcpy sink in sobj_add_string is reached via the a4 delimiter string;
 * the xstream bytes drive the tokenizer and the token list.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern int sub_4293B0(int a1, int *a2, char a3, char *a4);

/* xstream handle layout (memory-buffer mode, type == 2):
 *   word   0 (off   0): type = 2 (memory buffer)
 *   word   1 (off   4): buffer pointer
 *   word   2 (off   8): read index
 *   word   3 (off  12): length
 *   bytes 16 .. 527   : pushback buffer (512 bytes)
 *   word 132 (off 528): pushback count
 * Total 532 bytes; allocate 544 (136 words) for alignment headroom.
 */
#define XSTREAM_WORDS 136u  /* 544 bytes */

/* Token list head sentinel (doubly-linked list):
 *   word 0: prev  (== self when empty)
 *   word 1: next  (== self when empty)
 *   word 2: flags (cleared by sub_427070)
 */
#define LIST_HEAD_WORDS 8u

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    static const uint8_t empty_byte = 0;

    char a3 = 0;
    size_t a4_len = 0;
    const uint8_t *a4_bytes = NULL;
    const uint8_t *stream_bytes = &empty_byte;
    size_t stream_len = 0;

    if (Size >= 1) {
        a3 = (char)Data[0];
    }
    if (Size >= 2) {
        a4_len = Data[1];
        if (a4_len > Size - 2) {
            a4_len = Size - 2;
        }
        a4_bytes = Data + 2;
    }
    if (Size >= 2 + a4_len) {
        stream_bytes = Data + 2 + a4_len;
        stream_len = Size - 2 - a4_len;
    }

    /* a4 delimiter string, always NUL-terminated. */
    char a4buf[256];
    if (a4_len > 0) {
        memcpy(a4buf, a4_bytes, a4_len);
    }
    a4buf[a4_len] = '\0';

    /* xstream handle in memory-buffer mode. */
    uint32_t xstream[XSTREAM_WORDS];
    memset(xstream, 0, sizeof(xstream));
    xstream[0] = 2u;                                /* type = memory buffer */
    xstream[1] = (uint32_t)(uintptr_t)stream_bytes; /* buffer pointer */
    xstream[2] = 0u;                                /* read index */
    xstream[3] = (uint32_t)stream_len;              /* length */
    /* xstream[132] (pushback count) is already zero. */

    /* Token list head sentinel (empty list). */
    uint32_t list[LIST_HEAD_WORDS];
    memset(list, 0, sizeof(list));
    list[0] = (uint32_t)(uintptr_t)list;  /* prev = self */
    list[1] = (uint32_t)(uintptr_t)list;  /* next = self */

    (void)sub_4293B0((int)(uintptr_t)xstream, (int *)list, a3, a4buf);

    return 0;
}
