/*
 * proc_open - 0x417130   (entry of the source-to-sink path)
 *
 * Reconstructed from IDA decompile 417130.c and disassembly 417130.asm.
 *
 * Semantics preserved:
 *   - a1 is a 10-int descriptor block (a1[0..9]) holding three pipe records;
 *     sub_416F04() is called on a1, a1+3, a1+6 to set up stdin/stdout/stderr.
 *   - the command string (a2) is forwarded verbatim: in the forked child the
 *     shell is taken from $SHELL (default "/bin/sh") and executed as
 *         execl(shell, shell, "-c", a2, 0);
 *     the variadic argument list was recovered from the callsite window at
 *     0x4172E4..0x417300: $a0=$s1, $a1=$s1, $a2="-c", $a3=$s3(command),
 *     stack slot = 0.
 *   - child exits via _exit(127) if exec fails (0x41730C/0x417314/0x417318).
 *   - parent path records the pid, closes the child-side pipe ends and shuffles
 *     the read/write ends exactly as in the original (a1[2]=*a1, a1[5]=a1[3],
 *     a1[8]=a1[6]).
 */
#include "recon.h"

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-825_revc/contracts/contract_ac6cae200b0c/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-825_revc/contracts/contract_ac6cae200b0c/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int proc_open(int *a1, const char *a2)
{
    char *v4;      /* $s1 */
    pid_t v6;      /* $v0 */
    int v7;        /* $a0 */
    int v8;        /* $a0 */
    int v9;        /* $a0 */

    v4 = firmfuzz_getenv("SHELL");
    if (!v4)
        v4 = "/bin/sh";
    if (sub_416F04(a1, 0) || sub_416F04(a1 + 3, 1) || sub_416F04(a1 + 6, 2))
        return -1;
    v6 = fork();
    if (!v6)
    {
        sub_416FB0(a1);
        sub_416FB0(a1 + 3);
        sub_416FB0(a1 + 6);
        sink_hook_execl(v4, v4, "-c", a2, (char *)0);
        _exit(127);
    }
    if (v6 < 0)
    {
        fwrite("failed to forking", 1u, 0x11u, stderr);
        proc_close(a1);
        return -1;
    }
    v7 = a1[1];
    a1[9] = v6;
    close(v7);
    v8 = a1[4];
    a1[2] = *a1;
    close(v8);
    v9 = a1[7];
    a1[5] = a1[3];
    close(v9);
    a1[8] = a1[6];
    return 0;
}
