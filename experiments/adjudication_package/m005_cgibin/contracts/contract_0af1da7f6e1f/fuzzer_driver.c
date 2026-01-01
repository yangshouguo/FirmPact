/*
 * FirmFuzz libFuzzer harness for entry function sub_40F5A0.
 *
 * Entry: UPnP SOAP response-builder entry. The two recovered `const char *`
 * parameters (a1, a2) flow into sub_40F290 as the SOAP service name and
 * xmlns `%s` arguments of the sprintf sink (effective sink: sprintf;
 * vulnerability_model: memory_corruption / format_string).
 *
 * Seed ABI (argc_argv / bytes): the testcase bytes are a sequence of
 * NUL-terminated strings following the argv convention. The first segment
 * is delivered as a1, the second as a2. All parsing is bounded: the bytes
 * are copied into a NUL-terminated buffer and segments are delimited by
 * scanning for NUL with index bounds; no unbounded string scan is used.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry prototype (matches phase_03 core source definition). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_0af1da7f6e1f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F5A0(const char *a1, const char *a2);

/*
 * Build the two entry string arguments from bounded testcase bytes.
 *
 * The testcase is copied into a NUL-terminated (and NUL-padded) buffer so
 * that every extracted segment is a valid C string. Segments are split on
 * NUL bytes; the first two segments become *a1 and *a2. If fewer than two
 * segments exist, the missing arguments are set to the empty string so the
 * entry never receives a NULL `%s` argument (avoids "(null)" harness
 * artifacts).
 *
 * Returns the backing allocation (caller frees), or NULL on allocation
 * failure / size overflow.
 */
static char *firmfuzz_argv_backing(const uint8_t *data, size_t size,
                                   const char **a1, const char **a2)
{
    char *buf;
    size_t pos;
    size_t seg_start;
    unsigned nseg;

    if (size == (size_t)-1 || size + 2 < size)
        return NULL;

    buf = (char *)malloc(size + 2);
    if (buf == NULL)
        return NULL;

    if (size != 0)
        memcpy(buf, data, size);
    buf[size] = '\0';
    buf[size + 1] = '\0';

    *a1 = buf;
    *a2 = buf + size; /* default: empty strings */

    nseg = 0;
    seg_start = 0;
    pos = 0;
    while (pos <= size && nseg < 2)
    {
        if (buf[pos] == '\0')
        {
            if (nseg == 0)
                *a1 = buf + seg_start;
            else
                *a2 = buf + seg_start;
            nseg++;
            pos++;
            seg_start = pos;
        }
        else
        {
            pos++;
        }
    }

    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    const char *a1;
    const char *a2;
    char *backing;

    backing = firmfuzz_argv_backing(data, size, &a1, &a2);
    if (backing == NULL)
        return 0;

    /* Invoke the reconstructed entry with the two attacker-controlled
     * string parameters. They reach the sprintf sink inside sub_40F290 as
     * the `%s` arguments written into the fixed 4100-byte stack buffer. */
    sub_40F5A0(a1, a2);

    free(backing);
    return 0;
}
