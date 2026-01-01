/*
 * FirmFuzz libFuzzer driver for contract_f749121c00b8
 * entry: sub_41D93C (0x41d93c)
 * original sink: vsnprintf   effective sink: popen (command injection)
 *
 * Entry binding (runtime_api_contract.json):
 *   style      : bytes
 *   invocation : sub_41D93C(Data, Size);
 *   prototype  : int sub_41D93C(char *s, int a2, const char *a3, ...);
 *
 * The entry body lives in the reconstructed core source
 * (phase_03/core_sources/sub_41D93C.c); the runner performs the
 * deterministic popen -> sink_hook_popen rewrite on that source and links
 * it together with this driver. Only the prototype is needed here.
 */

#include <stddef.h>
#include <stdint.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_f749121c00b8/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_41D93C(char *s, int a2, const char *a3, ...);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    if (Size == 0)
        return 0;

    sub_41D93C((char *)Data, (int)Size);
    return 0;
}
