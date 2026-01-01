/*
 * Reconstruction for contract_68d18a1a2a3f
 * entry_function: sub_40F674 (0x40f674)
 * sink_function:  sprintf    (0x43ad94)
 *
 * Source-to-sink path:
 *   sub_40F674 -> sub_40F330 -> sprintf   (unbounded sprintf into stack buffer)
 *
 * sprintf (0x43ad94) is a libc import (disassembly fallback: `.extern sprintf`,
 * decompile returned None); it is declared by <stdio.h>.  It is the sink
 * endpoint and is not re-implemented here, to avoid inventing libc semantics.
 */

#include <stdio.h>

/*
 * func-name: sub_40F330
 * func-address: 0x40f330
 * export-type: decompile
 *
 * Builds the UPnP SOAP response body.  On the success path it performs
 * successive, unbounded sprintf() calls into the fixed-size stack buffer `s`
 * using caller-supplied strings (a2..a5): this is the overflow sink.  Every
 * control-flow path, buffer offset computation (v9/v10/v11/v12/v13), and
 * sprintf argument list is preserved.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_68d18a1a2a3f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F330(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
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
 * func-name: sub_40F674
 * func-address: 0x40f674
 * export-type: decompile
 *
 * Entry point of the path.  Forwards two attacker-plausible strings into
 * sub_40F330 with HTTP status 200 and null a4/a5.  ABI (mips o32) confirms the
 * 5-argument callsite: a0=0xC8 (200), a1=a1, a2=a2, a3=0, stack arg (a4)=0.
 */
int sub_40F674(const char *a1, const char *a2)
{
  sub_40F330(200, a1, a2, 0, 0);
  return 0;
}
