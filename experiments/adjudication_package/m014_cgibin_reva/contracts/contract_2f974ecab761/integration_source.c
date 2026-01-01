/*
 * Reconstructed source-to-sink path for contract_2f974ecab761.
 *
 *   entry_function : sub_40FAAC (0x40faac)
 *   sink_function  : sprintf   (0x43c018, libc import: .extern sprintf)
 *
 * Path:
 *   sub_40FAAC -> sub_40F8A0 -> sprintf
 *
 * sub_40FAAC forwards its two string arguments, together with the status
 * code 200 and two NULL flags, into sub_40F8A0.
 * sub_40F8A0 builds the UPnP SOAP envelope into the stack buffer `s` and
 * emits it, accumulating the total length into v13 for the Content-Length
 * header.  The sink calls are the sprintf() invocations below.
 *
 * The sink itself (0x43c018) is an external libc symbol with no decompile
 * body available (fallback reason: decompile returned None); it is provided
 * by <stdio.h> / libc and is therefore called directly rather than
 * re-implemented.
 */

#include <stdio.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_2f974ecab761/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F8A0(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
  int v9;             /* $v0 */
  int v10;            /* $s3 */
  char *v11;          /* $a0 */
  int v12;            /* $v0 */
  int v13;            /* $v0 */
  char s[4100];       /* [sp+28h] [-1004h] BYREF */

  if (a1 == 200)
  {
    puts("HTTP/1.1 200 OK\r");
    v9 = sprintf(
           s,
           "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.or"
           "g/soap/encoding/\">\n"
           "<s:Body>\n");
    v10 = v9;
    if (a4)
    {
      v11 = &s[v9];
      if (a5)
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
  return sink_hook_printf("%s", s);
}

int sub_40FAAC(const char *a1, const char *a2)
{
  sub_40F8A0(200, a1, a2, 0, 0);
  return 0;
}
