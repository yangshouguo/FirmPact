/*
 * libFuzzer harness driver for entry sub_420E5C (contract_b2241f0ab9b4).
 *
 * Reconstructed entry (reconstruction.c):
 *   int sub_420E5C(const char *a1, char *a2, char *a3, char *a4, char *a5)
 *
 * a1 is the attacker-controlled portal entry id. The caller (sub_421A2C)
 * derives a1 from a strtok("-") token, but for the harness we hand the fuzz
 * bytes straight to a1 as a NUL-terminated string so the full testcase bytes
 * flow into the command builder:
 *
 *   sprintf(v9, "xmldbc -g /portal/entry:%s/name", a1);
 *   v8 = popen(v9, "r");     <-- sink: shell command execution
 *
 * The runner's deterministic hook post-pass rewrites popen callsites to the
 * shared sink-hook runtime (do_not_execute_host_command / record_argument).
 * This driver only supplies the fuzzed a1 and valid output buffers; it emits
 * no per-testcase sink observations itself.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Entry prototype matching the reconstructed definition in reconstruction.c. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_b2241f0ab9b4/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_420E5C(const char *a1, char *a2, char *a3, char *a4, char *a5);

/*
 * v9 in the target is char[100] and holds:
 *   "xmldbc -g /portal/entry:" (24) + a1 + "/name" (5) + NUL
 * Cap a1 so the command buffer is not the dominant (out-of-scope) crash and
 * the full metacharacter-bearing payload still reaches the popen sink.
 */
#define PORTAL_ID_MAX 60

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    char a1[PORTAL_ID_MAX + 1];
    char a2[128];
    char a3[64];
    char a4[64];
    char a5[128];

    size_t n = size;
    if (n > PORTAL_ID_MAX)
        n = PORTAL_ID_MAX;

    memcpy(a1, data, n);
    a1[n] = '\0';

    memset(a2, 0, sizeof(a2));
    memset(a3, 0, sizeof(a3));
    memset(a4, 0, sizeof(a4));
    memset(a5, 0, sizeof(a5));

    sub_420E5C(a1, a2, a3, a4, a5);

    return 0;
}
