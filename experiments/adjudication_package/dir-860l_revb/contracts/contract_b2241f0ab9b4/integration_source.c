/*
 * Reconstruction of the bounded source-to-sink path for contract_b2241f0ab9b4.
 *
 *   sub_421A2C (0x421a2c)   [caller / dispatch: strtok("-") token -> a1]
 *     -> sub_420E5C (0x420e5c)   [entry, must_preserve]
 *          sprintf(v9, "xmldbc -g /portal/entry:%s/...", a1)   [command builder]
 *          -> popen(v9, "r")   (0x44c530)   [sink: shell command execution]
 *
 * Source: a1 (the portal entry id handed down by the caller) is interpolated
 * verbatim into the "xmldbc -g ..." command string that is passed to popen();
 * it is never validated or sanitized, so the injection path is preserved
 * exactly as recovered.
 *
 * Sink note: popen (0x44c530) is an *imported* libc symbol. Its disassembly
 * export (disassembly/44C530.asm) is "export-type: disassembly-fallback" /
 * "fallback-reason: decompile returned None" and contains only ".extern
 * popen" -- there is no in-firmware body to reconstruct. It is therefore kept
 * as the libc declaration from <stdio.h> and invoked verbatim; the downstream
 * harness hooks that execution sink (do_not_execute_host_command /
 * record_argument). pclose/fclose, fscanf, fgets, sprintf, strcmp, strcpy and
 * strchr are likewise libc imports.
 *
 * The control flow, branch order, fallthrough, buffers, error returns (-1) and
 * the successful return (0) below are the recovered logic of decompile/420E5C.c
 * and match disassembly/420E5C.asm (stack slots +18h/+1Ch/+20h/+24h/+88h/+ECh/
 * +120h, and the four popen callsites at 0x420EB0, 0x420F8C, 0x4212D0, 0x4213CC).
 */

#include <stdio.h>
#include <string.h>

/*
 * 0x420e5c  sub_420E5C
 *
 * Resolves the portal entry metadata for a1 by shelling out to the "xmldbc -g"
 * helper four times and parsing each response:
 *   1. .../name      "%s"        -> a2
 *   2. .../category  "%s"        -> a3, then remapped 2..6 -> name, else "Other"
 *   3. .../directory "%s"        -> "/<dir>" formatted into a5 (only when popen ok)
 *   4. .../folders   fgets(line) -> truncated at '\n', then the substring after
 *                                   the first '/' is copied into a4 (else empty)
 *
 * Every popen() failure path returns -1; a completed run returns 0.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_b2241f0ab9b4/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_420E5C(const char *a1, char *a2, char *a3, char *a4, char *a5)
{
  int i;          /* [sp+18h] folders-line scan index            */
  char *v7;       /* [sp+1Ch] first '/' found in the folders line */
  FILE *v8;       /* [sp+20h] popen() stream                     */
  char v9[100];   /* [sp+24h] command buffer (BYREF)             */
  char v10[100];  /* [sp+88h] directory buffer (BYREF)           */
  char v11[52];   /* [sp+ECh] raw folders line (BYREF)           */
  char v12[56];   /* [sp+120h] folders line copy (BYREF)         */

  v7 = NULL;
  sprintf(v9, "xmldbc -g /portal/entry:%s/name", a1);
  v8 = sink_hook_popen(v9, "r");
  if ( !v8 )
    return -1;
  fscanf(v8, "%s", a2);
  fclose(v8);
  sprintf(v9, "xmldbc -g /portal/entry:%s/category", a1);
  v8 = sink_hook_popen(v9, "r");
  if ( !v8 )
    return -1;
  fscanf(v8, "%s", a3);
  if ( !strcmp(a3, "2") )
  {
    strcpy(a3, "Music");
  }
  else if ( !strcmp(a3, "3") )
  {
    strcpy(a3, "Video");
  }
  else if ( !strcmp(a3, "4") )
  {
    strcpy(a3, "Picture");
  }
  else if ( !strcmp(a3, "5") )
  {
    strcpy(a3, "VNC_Info");
  }
  else if ( !strcmp(a3, "6") )
  {
    strcpy(a3, "TV_Card");
  }
  else
  {
    strcpy(a3, "Other");
  }
  fclose(v8);
  sprintf(v9, "xmldbc -g /portal/entry:%s/directory", a1);
  v8 = sink_hook_popen(v9, "r");
  if ( v8 )
  {
    fscanf(v8, "%s", v10);
    sprintf(a5, "/%s", v10);
    fclose(v8);
  }
  sprintf(v9, "xmldbc -g /portal/entry:%s/folders", a1);
  v8 = sink_hook_popen(v9, "r");
  if ( !v8 )
    return -1;
  fgets(v11, 50, v8);
  for ( i = 0; i < 50; ++i )
  {
    if ( v11[i] == 10 )
    {
      v11[i] = 0;
      break;
    }
  }
  strcpy(v12, v11);
  v7 = strchr(v12, 47);
  if ( v7 )
    strcpy(a4, ++v7);
  else
    *a4 = 0;
  fclose(v8);
  return 0;
}

/*
 * 0x421a2c  sub_421A2C
 *
 * Link-only caller (requirement: linkable_body_minimal_stub_ok). Its full body
 * lies outside this bounded path; a minimal, non-success linkable definition is
 * provided so the entry's caller resolves at link time. It does not touch the
 * sink dataflow reconstructed above.
 */
int sub_421A2C(int a1, char *a2, char *a3, int a4)
{
  (void)a1;
  (void)a2;
  (void)a3;
  (void)a4;
  return -1;
}
