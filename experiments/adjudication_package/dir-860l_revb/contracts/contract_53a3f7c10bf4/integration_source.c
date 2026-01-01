/*
 * Reconstruction of the bounded source-to-sink path.
 *
 *   contract_id    : contract_53a3f7c10bf4
 *   entry_function : sub_424D88 (0x424d88)
 *   sink_function  : popen       (0x44c530)   [command execution sink]
 *
 * Path: sub_424D88 -> popen(command = entry parameter a1, mode = "r")
 *
 * Behavior (recovered from decompile/424D88.c, offsets cross-checked against
 * disassembly/424D88.asm: 0x34=idx13, 0x10=idx4, 0x18=idx6, 0x1C=idx7):
 *
 *   1. popen(a1, "r")   -- the entry parameter a1 is passed verbatim as the
 *      shell command; "r" is the mode.
 *   2. If popen returns NULL the function returns -1 (error path).
 *   3. Bytes are read from the pipe stream and copied one at a time to the
 *      output stream (entry parameter a2) until EOF (-1) is seen.
 *   4. pclose(pipe_stream) then return 0.
 *
 * The IDA decompilation shows the firmware's 32-bit libc exposes a fast path
 * that selects between the locking (_fgetc_unlocked / _fputc_unlocked) and
 * direct-buffer (read/write through the FILE buffer pointers) variants of the
 * single-byte stream operations:
 *
 *   read:  stream->bufpos >= stream->bufread  ? _fgetc_unlocked(stream)
 *                                              : (c = *stream->bufpos++)
 *   write: stream->bufpos >= stream->bufwrite ? _fputc_unlocked(c, stream)
 *                                              : (*stream->bufpos++ = c)
 *
 * Both variants perform the same single-byte FILE read/write as the portable
 * fgetc/fputc interface, so that interface is used here as the documented
 * equivalent. The observable control flow is unchanged: popen -> NULL-check
 * (return -1) -> read/copy loop breaking on EOF (-1) -> pclose -> return 0.
 *
 * popen (0x44c530) is an imported libc symbol (the disassembly fallback shows
 * only ".extern popen"), so it is provided by <stdio.h> and invoked verbatim;
 * the downstream harness hooks the execution sink. pclose, fgetc and fputc
 * are likewise libc imports.
 */

#include <stdio.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_53a3f7c10bf4/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_424D88(const char *a1, FILE *a2)
{
    FILE *pipe_stream; /* popen() result, [sp+18h] in the decompilation */
    int c;             /* single byte / EOF, $v0 in the decompilation */

    pipe_stream = sink_hook_popen(a1, "r");
    if (pipe_stream == NULL)
        return -1;

    while ((c = fgetc(pipe_stream)) != EOF)
        fputc(c, a2);

    pclose(pipe_stream);
    return 0;
}
