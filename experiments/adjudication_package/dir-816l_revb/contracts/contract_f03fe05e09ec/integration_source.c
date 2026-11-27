/*
 * Reconstruction for contract_f03fe05e09ec
 * Source-to-sink path: sub_40F468 (entry) -> sub_40F290 -> sprintf (sink)
 *
 * Target ABI: MIPS o32. Arguments 0..3 are passed in $a0..$a3 and further
 * arguments (the 5th, a5) are passed on the stack. All functions below keep
 * their full argument lists so the ABI-visible call arguments are preserved.
 *
 * The sink `sprintf` (0x43ad90) has no decompile body (`fallback-reason:
 * decompile returned None`); its disassembly is a literal `.extern sprintf`,
 * i.e. it is the libc implementation. It is therefore declared through
 * <stdio.h> rather than replaced by a synthesized body, so the real sink
 * semantics are preserved.
 */

#include <stdio.h>

/* 0x40f290 : builds the UPnP/SOAP HTTP response and writes it to stdout.
 * must_preserve=true - on the source-to-sink path; controls all sink
 * argument construction. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_f03fe05e09ec/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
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

/* 0x40f468 : entry function. Calls the responder with status 200 and
 * passes the two caller-supplied strings through; the 4th and 5th
 * arguments (a4, a5) are the literal 0 stored in $a3 and on the stack. */
int sub_40F468(const char *a1, const char *a2)
{
  sub_40F290(200, a1, a2, 0, 0);
  return 0;
}
