/*
 * Reconstructed source-to-sink slice (firmware semantics preserved).
 *
 * contract_id : contract_9c00f7851f25
 * entry       : sub_40F5D4 @ 0x40f5d4
 * path        : sub_40F5D4 -> sub_40F290 @ 0x40f290 -> sprintf @ 0x43ad90 (sink)
 *
 * Only the functions on the slice (and the sink declaration from libc) are
 * reproduced here. Control flow, branch order, buffer offsets, format strings
 * and sink-argument construction follow the decompiled firmware.
 */

#include <stdio.h>

/*
 * 0x40f290
 * SOAP response / SOAP fault builder. On the entry-to-sink path: the
 * attacker-influenced strings (a2 = action/service, a3 = namespace,
 * a4 = argument name, a5 = argument value) are formatted into the fixed
 * stack buffer s[4100] by successive sprintf() calls, and the accumulated
 * result is emitted with printf(). a1 selects the 200-OK body versus the
 * 500-Error fault body.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_9c00f7851f25/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F290(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
  int v9; // $v0
  int v10; // $s3
  char *v11; // $a0
  int v12; // $v0
  int v13; // $v0
  char s[4100]; // [sp+28h] [-1004h] BYREF

  if ( a1 == 200 )
  {
    puts("HTTP/1.1 200 OK\r");
    v9 = sprintf(
           s,
           "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.or"
           "g/soap/encoding/\">\n"
           "<s:Body>\n");
    v10 = v9;
    if ( a4 )
    {
      v11 = &s[v9];
      if ( a5 )
        v12 = sprintf(v11, "<u:%sResponse xmlns:u=\"%s\"><%s>%s</%s></u:%sResponse>\n", a2, a3, a4, a5, a4, a2);
      else
        v12 = sprintf(v11, "<u:%sResponse xmlns:u=\"%s\"><%s/></u:%sResponse>\n", a2, a3, a4, a2);
    }
    else
    {
      v12 = sprintf(&s[v9], "<u:%sResponse xmlns:u=\"%s\" />\n", a2, a3);
    }
    v13 = v12 + v10 + sprintf(&s[v12 + v10], "</s:Body>\n</s:Envelope>\r\n\r\n");
  }
  else
  {
    puts("HTTP/1.1 500 Internal Server Error\r");
    v13 = sprintf(
            s,
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/ s:encodingStyle=\"http://schemas.xmlsoap.org"
            "/soap/encoding/\">\n"
            "\t<s:Body>\n"
            "\t\t<s:Fault>\n"
            "\t\t\t<faultcode>s:Client</faultcode>\n"
            "\t\t\t<faultstring>UPnPError</faultstring>\n"
            "\t\t\t<detail>\n"
            "\t\t\t\t<UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">\n"
            "\t\t\t\t\t<errorCode>%d</errorCode>\n"
            "\t\t\t\t\t<errorDescription>%s</errorDescription>\n"
            "\t\t\t\t</UPnPError>\n"
            "\t\t\t</detail>\n"
            "\t\t</s:Fault>\n"
            "\t</s:Body>\n"
            "</s:Envelope>\r\n"
            "\r\n",
            a1,
            "Action Failed");
  }
  sink_hook_printf("Content-Type: text/xml;\r\nContent-Length: %d\r\nEXT:\r\n\r\n", v13);
  return sink_hook_printf(s);
}

/*
 * 0x40f5d4
 * Entry function: fixes the status code (200) and forwards the two
 * incoming action/namespace strings unchanged; the remaining two
 * argument slots (argument name / argument value) are passed as NULL,
 * which selects the "<%s/>" self-closing branch in sub_40F290.
 *
 * Variadic/ABI callsite: sub_40F290(200, a1, a2, 0, 0) -- 5 arguments
 * (4 in o32 argument registers plus the 5th, 0, on the stack).
 */
int sub_40F5D4(const char *a1, const char *a2)
{
  sub_40F290(200, a1, a2, 0, 0);
  return 0;
}
