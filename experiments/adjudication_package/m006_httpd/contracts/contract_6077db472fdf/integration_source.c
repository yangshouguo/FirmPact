/*
 * func-name: measure_uplink_bandwidth
 * func-address: 0x4305cc
 * callers: 0x42033c
 * callees: 0x1006efc8, 0x1006f04c, 0x1006f070, 0x1006f088, 0x1006f1f0
 *
 * Entry function of the bounded source-to-sink path.  Sink:
 *   fopen("/var/tmp/bandwidth_result.txt", "r")   @ 0x1006f070
 *
 * Compiled with -mno-abicalls / o32-style register conventions this body is
 * equivalent to the IDA __fastcall form: one pointer argument, pointer result.
 */

#include "fw_recon.h"

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_6077db472fdf/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
char *measure_uplink_bandwidth(char *dest)
{
  FILE *v2;               /* $s0 */
  char *result;           /* $v0 */
  unsigned char ptr[32];  /* [sp+18h] [-20h] BYREF, _DWORD[8] */

  memset(ptr, 0, sizeof(ptr));
  v2 = sink_hook_fopen("/var/tmp/bandwidth_result.txt", "r");
  if ( v2 )
  {
    fread(ptr, 0x20u, 1u, v2);
    if ( strlen((const char *)ptr) >= 2 )
      strcpy(dest, (const char *)ptr);
    else
      strcpy(dest, "0");
    return (char *)fclose(v2);
  }
  else
  {
    result = (char *)"0";
    strcpy(dest, "0");
  }
  return result;
}
