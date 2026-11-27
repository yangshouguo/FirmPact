/*
 * libFuzzer driver for decompiled firmware entry sub_4149D4 @ 0x4149D4.
 *
 * Reconstructed source-to-sink path:
 *   a1 (attacker-controlled command string) -> popen(a1, "r")
 *   -> stream command output into a2 (output FILE / buffer).
 *
 * Vulnerability model: command_injection (effective sink: popen).
 * The runner deterministically rewrites popen in the reconstructed source to a
 * shared sink-hook runtime (sink_hook_popen), which intercepts and records the
 * argument without executing a host command. This driver only builds the
 * attacker-controlled command string from the fuzz input and supplies a valid,
 * non-fuzzed output stream as the structural second argument.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_152527edc9b6/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef __FASTCALL_DEFINED
#define __FASTCALL_DEFINED
#define __fastcall
#endif

typedef unsigned int _DWORD;

/* Reconstructed entry (sub_4149D4 @ 0x4149D4), matching the decompiled
 * definition in the core source. */
int __fastcall sub_4149D4(const char *a1, _DWORD *a2);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char *cmd;
  _DWORD *out;

  /* a1: attacker-controlled command string, taken verbatim from fuzz bytes.
   * A trailing NUL is appended; embedded NULs truncate the command naturally
   * when it reaches the execution sink. */
  cmd = (char *)malloc(Size + 1);
  if (cmd == NULL)
    return 0;
  memcpy(cmd, Data, Size);
  cmd[Size] = '\0';

  /*
   * a2: structural output destination (not attacker controlled).
   * stderr is unbuffered and write-only (_IO_NO_READS), so the 32-bit
   * _DWORD-indexed reads in the decompiled body (a2[4], a2[7], a2[13]) land on
   * NULL read/write-end fields and resolve to the safe fputc path; the wild
   * `*v6 = v9` write is never reachable.
   */
  out = (_DWORD *)stderr;

  sub_4149D4(cmd, out);

  free(cmd);
  return 0;
}
