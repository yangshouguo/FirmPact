/*
 * Reconstruction for contract_dfbd8cbdad17
 * Path: sub_40F5D8 (0x40f5d8) -> sub_40F330 (0x40f330) -> sprintf (0x43ad94)
 *
 * Source-to-sink path reconstructed from IDA decompilation and MIPS o32
 * disassembly. The sink endpoint sprintf (0x43ad94) is an external library
 * symbol (export-type: disassembly-fallback, callees: none, .extern sprintf);
 * it is provided by libc and declared via <stdio.h>.
 *
 * Vulnerable behavior preserved: unbounded sprintf() writes into the fixed
 * stack buffer `char s[4100]` in sub_40F330 using attacker-influenced strings
 * forwarded by the entry function.
 */

#include <stdio.h>

/*
 * sub_40F330  @ 0x40f330
 * Callers: 0x40f4d4, 0x40f508, 0x40f53c, 0x40f570, 0x40f5a4, 0x40f5d8,
 *          0x40f60c, 0x40f640, 0x40f674, 0x40f6a8, 0x40f898, 0x40fa64,
 *          0x40fc68, 0x40fe64
 * Callees: 0x43ad94 (sprintf), 0x43aea4 (printf), 0x43aeec (puts)
 *
 * Builds a UPnP/SOAP HTTP response. On the 200 path it appends the action
 * response, mirroring the firmware's exact format strings and buffer offsets.
 * The stack buffer is 0x1004 (4100) bytes and is filled with unbounded
 * sprintf() calls — the source-to-sink sink-argument construction is
 * preserved verbatim.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_dfbd8cbdad17/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F330(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
  int v9;             /* $v0 */
  int v10;            /* $s3 */
  char *v11;          /* $a0 */
  int v12;            /* $v0 */
  int v13;            /* $v0 */
  char s[4100];       /* [sp+28h] [-1004h] BYREF */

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
 * sub_40F5D8  @ 0x40f5d8  (entry)
 * Callers: none
 * Callees: 0x40f330
 *
 * Forwards attacker-plausible strings (a1, a2) into sub_40F330 together with
 * the fixed status code 200 and two NULL arguments. The 5th argument is
 * passed on the stack per the MIPS o32 ABI (sw $zero, 0x24+var_14($sp) in the
 * call delay slot).
 */
int sub_40F5D8(const char *a1, const char *a2)
{
  sub_40F330(200, a1, a2, 0, 0);
  return 0;
}
