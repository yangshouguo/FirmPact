/*
 * Reconstructed source-to-sink path for contract_3d1874b7ae9b
 *
 *   entry : sub_40F4D4   (0x40f4d4)
 *   mid   : sub_40F330   (0x40f330)
 *   sink  : sprintf      (0x43ad94)
 *
 * Reconstructed from IDA decompilation/disassembly of dir-818lw_reva.
 * The sink (sprintf) is a standard C library routine and is provided by
 * <stdio.h>; it is intentionally not re-implemented here.
 */

#include <stdio.h>
#include <string.h>

/* IDA emits __fastcall for the o32 register-argument convention. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_3d1874b7ae9b/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef __fastcall
#define __fastcall
#endif

/*
 * sub_40F330 (0x40f330)
 *
 * Builds a UPnP SOAP response. When a1 == 200 a success envelope is
 * emitted, otherwise a SOAP Fault envelope is emitted. a2 is the action
 * name, a3 the service type URN, a4/a5 optional argument name/value.
 *
 * The calls to sprintf() here are the sink; their argument construction
 * (buffer offsets, format strings, and source operands) is preserved.
 */
int __fastcall sub_40F330(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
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
 * sub_40F4D4 (0x40f4d4)
 *
 * Entry function. Dispatches the SOAP action handler with a fixed 200
 * result code: sub_40F330(200, a1, a2, 0, 0). Register ABI recovery
 * (0x40f4d4): $a0 = 200 (li 0xC8), $a1 = incoming $a0, $a2 = incoming
 * $a1, $a3 = 0, fifth argument (stack at the callsite) = 0.
 */
int __fastcall sub_40F4D4(const char *a1, const char *a2)
{
  sub_40F330(200, a1, a2, 0, 0);
  return 0;
}
