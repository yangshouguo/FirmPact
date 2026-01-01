/*
 * Reconstruction for contract_f571cfc333f3
 * Source-to-sink path: sub_40FA44 -> sub_40F8A0 -> sprintf
 *
 * The sink endpoint (address 0x43c018) is the external libc symbol
 * `sprintf` (export-type disassembly-fallback, ".extern sprintf"), so it
 * is declared through <stdio.h> rather than reimplemented. The sink
 * behaviour is exercised at the callsites below with the recovered
 * argument lists and their original order.
 */

#include <stdio.h>

/* Sink declaration provided by <stdio.h>:
 *   int sprintf(char *str, const char *format, ...);
 */

/*
 * sub_40F8A0  @ 0x40f8a0
 * Builds the SOAP response body into a stack buffer `s` and emits the
 * HTTP headers/content. Carries a2/a3 (and optionally a4/a5) strings to
 * the sprintf sink. must_preserve=true.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_f571cfc333f3/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F8A0(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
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
 * sub_40FA44  @ 0x40fa44  (entry)
 * Forwards a1/a2 to sub_40F8A0 with status 200; a4/a5 are null so the
 * "<%s/>" variant of the response body is taken. must_preserve=true.
 *
 * Variadic callsite to sub_40F8A0 has 5 required arguments, recovered as
 * (200, a1, a2, 0, 0); the final argument is passed on the stack per the
 * MIPS o32 ABI.
 */
int sub_40FA44(const char *a1, const char *a2)
{
  sub_40F8A0(200, a1, a2, 0, 0);
  return 0;
}
