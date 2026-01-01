/*
 * libFuzzer driver for decompiled entry function sub_424D88.
 *
 *   contract_id : contract_53a3f7c10bf4
 *   entry       : sub_424D88 (0x424d88)
 *   sink        : popen (command execution) -- the runner's deterministic
 *                 post-pass rewrites this callsite to sink_hook_popen so the
 *                 argument is recorded and host command execution is blocked.
 *
 * Entry signature (reconstructed):
 *     int sub_424D88(const char *a1, FILE *a2)
 *
 *   a1 : shell command, passed verbatim to popen(a1, "r").
 *   a2 : output stream the copied pipe bytes are written to.
 *
 * The firmware_state_model declares a single input channel of kind "bytes"
 * with fuzz_source=true. The testcase bytes are therefore the
 * attacker-controlled command string, NUL-terminated here.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* No header declares the reconstructed entry; provide the explicit prototype. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_53a3f7c10bf4/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_424D88(const char *a1, FILE *a2);

#define MAX_CMD_LEN 4096

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    char *cmd;
    FILE *out;
    int rc;

    if (size > MAX_CMD_LEN)
        size = MAX_CMD_LEN;

    cmd = (char *)malloc(size + 1);
    if (cmd == NULL)
        return 0;
    if (size > 0)
        memcpy(cmd, data, size);
    cmd[size] = '\0';

    /*
     * a2 is the output stream. Use a private temp stream so fuzzer output is
     * not polluted; fall back to stdout if the temp stream cannot be created.
     * The entry never writes to a2 when popen returns NULL, so a NULL temp
     * stream would still be safe, but stdout keeps a2 unconditionally valid.
     */
    out = tmpfile();
    if (out == NULL)
        out = stdout;

    rc = sub_424D88(cmd, out);

    if (out != stdout)
        fclose(out);
    free(cmd);

    (void)rc;
    return 0;
}
