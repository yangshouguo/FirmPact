/*
 * Reconstruction artifacts for contract_14c2594946b2
 * entry_function : sub_40FC18   (0x40fc18)
 * sink_function  : sprintf      (0x43c018, libc .extern)
 *
 * Source-to-sink path:
 *   sub_40FC18  ->  sub_40F8A0  ->  sprintf (sink)
 *
 * Calling convention on the source MIPS O32 binary:
 *   a0..a3 = first four arguments, remaining arguments passed on the stack.
 *   sub_40FC18 calls sub_40F8A0 with five arguments (200, a1, a2, 0, 0):
 *     a0=200, a1=a1, a2=a2, a3=0, stack[0]=0.
 *   sprintf is the standard C library routine (IDA export type "disassembly-fallback",
 *   symbol `.extern sprintf`); it is declared through <stdio.h> and is intentionally
 *   left to libc rather than re-implemented.
 */

#include <stdio.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_14c2594946b2/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F8A0(int a1, const char *a2, const char *a3, const char *a4, const char *a5);

int sub_40F8A0(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
  int v9;    // $v0  (length returned by the envelope-header sprintf)
  int v10;   // $s3  (saved header length)
  char *v11; // $a0  (write cursor into s)
  int v12;   // $v0  (length returned by the body sprintf)
  int v13;   // $v0  (total content length)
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

int sub_40FC18(const char *a1, const char *a2)
{
  sub_40F8A0(200, a1, a2, 0, 0);
  return 0;
}
