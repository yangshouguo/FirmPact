/*
 * Reconstructed source-to-sink path.
 *   contract_id : contract_bc54caf29d81
 *   entry       : ssdpcgi_main    (0x40e0f0)
 *   sink        : system          (0x43ae9c, imported from the C library:
 *                                  IDA disassembly fallback is ".extern system")
 *
 * Path (bounded):
 *   ssdpcgi_main  reads CGI env inputs HTTP_ST / REMOTE_ADDR / REMOTE_PORT /
 *                 SERVER_ID, applies the backtick-only guard
 *                 (strchr(x, 96) == 0), selects an M-SEARCH.sh command
 *                 template based on the HTTP_ST prefix, and forwards the
 *                 template plus the source strings to lxmldbc_system.
 *   lxmldbc_system  vsnprintf()s the template into a stack buffer and
 *                 forwards it to system().
 *   system          executes the built command (sink endpoint).
 *
 * Semantics preserved: control-flow / branch order, the backtick-only
 * filter, error/cleanup returns, the shared sink callsite label LABEL_21,
 * all source-to-argument propagations and the full variadic argument list
 * (6 args for the devices/services/uuid templates, 5 for ssdpall/rootdevice).
 *
 * String constants recovered from the image:
 *   0x424a44 "HTTP_ST"      0x423c94 "REMOTE_ADDR"
 *   0x424a4c "REMOTE_PORT"  0x424a58 "SERVER_ID"
 *   0x424a70 "%s ssdpall %s:%s %s &"
 *   0x424ab8 "%s rootdevice %s:%s %s &"
 *   0x424adc "%s uuid %s:%s %s %s &"
 *   0x424b08 "%s devices %s:%s %s %s &"
 *   0x424b30 "%s services %s:%s %s %s &"
 *   0x424a88 "/etc/scripts/upnp/M-SEARCH.sh"
 */

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 0x415f64 : variadic command builder; forwards the built command to
 * system() (the sink). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int lxmldbc_system(char *format, ...);

/*
 * 0x40e0f0
 *
 * a1 is the CGI argument count ($a0). The command is only built when the
 * CGI is invoked with exactly two arguments.
 */
int ssdpcgi_main(int a1)
{
  int result;              /* $v0                                   */
  char *v2;                /* $s0 - getenv("HTTP_ST")               */
  char *v3;                /* $s3 - getenv("REMOTE_ADDR")           */
  char *v4;                /* $v0 - getenv("SERVER_ID")             */
  char *v5;                /* $s2 - getenv("REMOTE_PORT")           */
  const char *v6;          /* $s1 - SERVER_ID                       */
  bool v7;                 /* condition flag                        */
  char *v8;                /* $a0 - active format string            */

  result = -1;
  if ( a1 == 2 )
  {
    v2 = firmfuzz_getenv("HTTP_ST");
    v3 = firmfuzz_getenv("REMOTE_ADDR");
    v5 = firmfuzz_getenv("REMOTE_PORT");
    v4 = firmfuzz_getenv("SERVER_ID");
    v6 = v4;
    if ( v2 && v3 && v5 )
    {
      v7 = v4 == 0;
      result = -1;
      if ( !v7 )
      {
        v7 = strchr(v2, 96) != 0;
        result = -1;
        if ( !v7 )
        {
          v7 = strchr(v3, 96) != 0;
          result = -1;
          if ( !v7 )
          {
            v7 = strchr(v5, 96) != 0;
            result = -1;
            if ( !v7 )
            {
              v7 = strchr(v6, 96) != 0;
              result = -1;
              if ( !v7 )
              {
                if ( !strncmp(v2, "ssdp:all", 8u) )
                {
                  v8 = "%s ssdpall %s:%s %s &";
LABEL_21:
                  lxmldbc_system(v8, "/etc/scripts/upnp/M-SEARCH.sh",
                                 v3, v5, v4, v2);
                  return 0;
                }
                if ( !strncmp(v2, "upnp:rootdevice", 0xFu) )
                {
                  v8 = "%s rootdevice %s:%s %s &";
                  goto LABEL_21;
                }
                if ( !strncmp(v2, "uuid:", 5u) )
                {
                  v8 = "%s uuid %s:%s %s %s &";
                  goto LABEL_21;
                }
                v7 = strncmp(v2, "urn:", 4u) != 0;
                result = 0;
                if ( v7 )
                  return result;
                if ( strstr(v2, ":device:") )
                {
                  v8 = "%s devices %s:%s %s %s &";
                  goto LABEL_21;
                }
                if ( strstr(v2, ":service:") )
                {
                  v8 = "%s services %s:%s %s %s &";
                  goto LABEL_21;
                }
                return 0;
              }
            }
          }
        }
      }
    }
    else
    {
      return -1;
    }
  }
  return result;
}

/*
 * 0x415f64
 *
 * Formats the variadic arguments into a 1028-byte stack buffer (0x400 bytes
 * of usable space) and forwards the result to system(). The forwarding must
 * remain intact: it is what keeps the sink reachable with the constructed
 * command.
 */
int lxmldbc_system(char *format, ...)
{
  char s[1028];            /* [sp+1Ch] [-404h] */
  va_list arg;             /* [sp+42Ch] [+Ch]  */

  va_start(arg, format);
  vsnprintf(s, 0x400u, format, arg);
  return sink_hook_system(s);
}
