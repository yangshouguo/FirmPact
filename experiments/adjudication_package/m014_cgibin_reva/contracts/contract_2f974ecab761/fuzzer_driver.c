/*
 * libFuzzer driver for reconstructed entry function sub_40FAAC.
 *
 *   sub_40FAAC -> sub_40F8A0 -> sprintf
 *
 * sub_40FAAC forwards two attacker-controlled strings (UPnP action name and
 * namespace URI) into sub_40F8A0, which copies them into the fixed 4100-byte
 * stack buffer `s` via sprintf. The testcase bytes are framed as a sequence
 * of NUL-terminated strings; the first two feed the entry path and all four
 * also feed the fuller sub_40F8A0 branch (a4/a5 non-NULL) so every sprintf
 * callsite is reached with attacker-controlled %s data.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Reconstructed functions (defined in reconstruction.c). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_2f974ecab761/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40FAAC(const char *a1, const char *a2);
int sub_40F8A0(int a1, const char *a2, const char *a3, const char *a4, const char *a5);

#define HARNESS_STR_CAP 8192u
#define HARNESS_STR_SLOTS 4u

static char g_str[HARNESS_STR_SLOTS][HARNESS_STR_CAP + 1];

/*
 * Frame the testcase as up to `slots` NUL-terminated strings. Each entry is
 * bounded to HARNESS_STR_CAP bytes and always NUL-terminated. A missing or
 * empty entry yields the empty string.
 */
static void harness_split_strings(const uint8_t *data, size_t size, size_t slots)
{
    size_t off = 0;
    size_t i;

    for (i = 0; i < slots; ++i) {
        size_t start = off;
        size_t len;

        while (off < size && data[off] != '\0') {
            ++off;
        }
        len = off - start;
        if (len > HARNESS_STR_CAP) {
            len = HARNESS_STR_CAP;
        }
        if (len != 0) {
            memcpy(g_str[i], data + start, len);
        }
        g_str[i][len] = '\0';

        /* Consume exactly one NUL terminator when present. */
        if (off < size && data[off] == '\0') {
            ++off;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    harness_split_strings(data, size, HARNESS_STR_SLOTS);

    /* Entry path: sub_40FAAC(a1, a2) -> sub_40F8A0(200, a1, a2, 0, 0). */
    sub_40FAAC(g_str[0], g_str[1]);

    /* Full sink path: exercise the a4/a5 non-NULL sprintf branches with the
     * same attacker-controlled strings. */
    sub_40F8A0(200, g_str[0], g_str[1], g_str[2], g_str[3]);

    return 0;
}
