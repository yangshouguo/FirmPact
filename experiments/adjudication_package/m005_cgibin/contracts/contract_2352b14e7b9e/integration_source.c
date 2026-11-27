/*
 * Reconstruction of a bounded source-to-sink path.
 *
 *   contract : contract_2352b14e7b9e
 *   entry    : sub_40F434 (0x40f434)
 *   path     : sub_40F434 -> sub_40F290 -> sprintf (0x43ad90)
 *
 * Sink note: sprintf is an external libc symbol in the firmware image
 * (disassembly export records only ".extern sprintf", decompile returned
 * None).  There is no firmware body to reconstruct, so the sink is reached
 * through the standard C library declaration provided by <stdio.h>; no
 * replacement body is invented for it.
 *
 * Variadic/ABI note for the entry -> callee callsite:
 *   sub_40F290(200, a1, a2, 0, 0)  -- 5 arguments.
 *   o32 argument registers carry args 0..3 ($a0=0xC8, $a1=orig a0,
 *   $a2=orig a1, $a3=0); arg 4 is stack-passed and written as zero in the
 *   jal delay slot (sw $zero, 16($sp)).  The callee reads that fifth
 *   argument as `a5`, so all five recovered arguments and their positions
 *   are preserved.
 */

#include <stdio.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_2352b14e7b9e/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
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

int sub_40F434(const char *a1, const char *a2)
{
  sub_40F290(200, a1, a2, 0, 0);
  return 0;
}
