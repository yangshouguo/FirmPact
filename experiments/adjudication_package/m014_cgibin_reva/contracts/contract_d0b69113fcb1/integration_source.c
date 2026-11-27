/*
 * Reconstruction of contract_d0b69113fcb1
 * Source-to-sink path: sub_40FBB0 (0x40fbb0) -> sub_40F8A0 (0x40f8a0) -> sprintf (0x43c018)
 *
 * sub_40FBB0 : entry function. Forwards its two string arguments to the
 *              200 (HTTP OK) response builder along with two null arguments.
 * sub_40F8A0 : response builder. Formats a UPnP/SOAP response into a fixed
 *              4100-byte stack buffer using sprintf, then writes HTTP headers.
 * sprintf    : libc formatting sink; declared via <stdio.h> (assembly exports
 *              it as ".extern sprintf", so it resolves at link time against
 *              the C library and has no in-binary body to reconstruct).
 *
 * ABI note: sub_40FBB0 calls sub_40F8A0 with five arguments. Under the MIPS
 * o32 ABI the first four live in $a0-$a3 and the fifth is passed on the stack;
 * the delay slot of the `jal` stores $zero into that stack slot, giving the
 * fifth argument the value 0. The decompile's visible argument list already
 * reflects all five arguments, so the recovery is complete and no argument is
 * left as an unresolved semantic gap.
 *
 * Control flow, branch order, the fixed-size stack buffer, the three sprintf
 * format variants and the sink-argument construction are preserved verbatim.
 */

#include <stdio.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_d0b69113fcb1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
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

int sub_40FBB0(const char *a1, const char *a2)
{
  sub_40F8A0(200, a1, a2, 0, 0);
  return 0;
}
