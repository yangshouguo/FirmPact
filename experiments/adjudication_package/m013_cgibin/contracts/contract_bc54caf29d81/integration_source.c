/*
 * Reconstructed source for contract contract_bc54caf29d81
 *
 * Source-to-sink path:
 *   ssdpcgi_main (0x40f390)  ->  lxmldbc_system (0x414514)  ->  system (0x4354d8)
 *
 * ssdpcgi_main reads attacker-influenced CGI environment variables and
 * dispatches on HTTP_ST, then forwards a vsnprintf-formatted shell command to
 * the sink. lxmldbc_system is the sink-argument builder: it formats a stack
 * buffer with the variadic arguments and passes it to libc `system`.
 *
 * The 0x40F390 assembly materializes five distinct lxmldbc_system call sites
 * (the decompiler merged them into a shared tail with a single visible
 * argument). Each recovered call site is reproduced here with its full,
 * assembly-proven argument surface:
 *
 *   lxmldbc_system("%s ssdpall %s:%s %s &",       script, REMOTE_ADDR, REMOTE_PORT, SERVER_ID);
 *   lxmldbc_system("%s rootdevice %s:%s %s &",    script, REMOTE_ADDR, REMOTE_PORT, SERVER_ID);
 *   lxmldbc_system("%s uuid %s:%s %s %s &",       script, REMOTE_ADDR, REMOTE_PORT, SERVER_ID, HTTP_ST);
 *   lxmldbc_system("%s devices %s:%s %s %s &",    script, REMOTE_ADDR, REMOTE_PORT, SERVER_ID, HTTP_ST);
 *   lxmldbc_system("%s services %s:%s %s %s &",   script, REMOTE_ADDR, REMOTE_PORT, SERVER_ID, HTTP_ST);
 *
 * ABI mapping (MIPS o32): a0 = format, a1 = "/etc/scripts/upnp/M-SEARCH.sh",
 * a2 = REMOTE_ADDR ($s3), a3 = REMOTE_PORT ($s2), sp+0x10 = SERVER_ID ($s1),
 * sp+0x14 = HTTP_ST ($s0, only for the 6-argument call sites).
 */

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Sink-argument builder (0x414514).
 *
 * Real variadic wrapper: va_start -> vsnprintf(s, 0x400, format, arg) ->
 * system(s). This preserves the printf-style variadic consumption that builds
 * the command string consumed by the `system` sink.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int lxmldbc_system(char *format, ...)
{
  char s[1028]; // [sp+1Ch] [-404h] BYREF
  va_list arg;  // [sp+42Ch] [+Ch] BYREF

  va_start(arg, format);
  vsnprintf(s, 0x400u, format, arg);
  va_end(arg);
  return sink_hook_system(s);
}

/* Entry function (0x40f390). */
int ssdpcgi_main(int a1)
{
  int result; // $v0
  char *v2;   // $s0  HTTP_ST
  char *v3;   // $s3  REMOTE_ADDR
  char *v4;   // $s1  SERVER_ID
  char *v5;   // $s2  REMOTE_PORT
  bool v7;    // dc

  result = -1;
  if ( a1 == 2 )
  {
    v2 = firmfuzz_getenv("HTTP_ST");
    v3 = firmfuzz_getenv("REMOTE_ADDR");
    v5 = firmfuzz_getenv("REMOTE_PORT");
    v4 = firmfuzz_getenv("SERVER_ID");
    if ( v2 && v3 && v5 && v4 )
    {
      if ( !strncmp(v2, "ssdp:all", 8u) )
      {
        lxmldbc_system("%s ssdpall %s:%s %s &", "/etc/scripts/upnp/M-SEARCH.sh", v3, v5, v4);
        return 0;
      }
      if ( !strncmp(v2, "upnp:rootdevice", 0xFu) )
      {
        lxmldbc_system("%s rootdevice %s:%s %s &", "/etc/scripts/upnp/M-SEARCH.sh", v3, v5, v4);
        return 0;
      }
      if ( !strncmp(v2, "uuid:", 5u) )
      {
        lxmldbc_system("%s uuid %s:%s %s %s &", "/etc/scripts/upnp/M-SEARCH.sh", v3, v5, v4, v2);
        return 0;
      }
      v7 = strncmp(v2, "urn:", 4u) != 0;
      result = 0;
      if ( v7 )
        return result;
      if ( strstr(v2, ":device:") )
      {
        lxmldbc_system("%s devices %s:%s %s %s &", "/etc/scripts/upnp/M-SEARCH.sh", v3, v5, v4, v2);
        return 0;
      }
      if ( strstr(v2, ":service:") )
      {
        lxmldbc_system("%s services %s:%s %s %s &", "/etc/scripts/upnp/M-SEARCH.sh", v3, v5, v4, v2);
        return 0;
      }
      return 0;
    }
    else
    {
      return -1;
    }
  }
  return result;
}
