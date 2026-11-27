/*
 * State-aware libFuzzer driver for entry function sub_4080F0.
 *
 * Entry signature (reconstructed):
 *   int sub_4080F0(char *a1);   // a1 = firmware path passed via CLI optarg
 *
 * Input channel: argv_path (file_or_stdin). The single scalar pointer
 * argument carries an attacker-controlled filesystem path that reaches the
 * fopen(path, "r+") sink. Testcase bytes are framed as one bounded,
 * NUL-terminated path string and passed directly so the path_argument_contains
 * fuzz_bytes evidence is preserved for the sink hook runtime.
 *
 * The runner performs deterministic sink rewrites (fopen -> sink_hook_fopen)
 * on the reconstructed core source, so this driver must only reach the entry
 * and must not execute host sink code itself.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_e1203f7036b3/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4080F0(char *a1);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    char path[4096];
    size_t n;

    if (size >= sizeof(path))
        n = sizeof(path) - 1;
    else
        n = size;

    memcpy(path, data, n);
    path[n] = '\0';

    (void)sub_4080F0(path);
    return 0;
}
