/*
 * Reconstructed source-to-sink path
 * ---------------------------------
 * contract_id       : contract_647e5131a88c
 * entry_function    : sub_40F608  (0x40f608)
 * sink_function     : sprintf    (0x43ad90)
 * path              : sub_40F608 -> sub_40F290 -> sprintf
 *
 * ABI notes (mips o32, from disassembly 40F608.asm / 40F290.asm):
 *   - integer args are passed in $a0..$a3; further args go on the stack
 *     starting at caller sp+0x10.
 *   - Entry callsite sub_40F290(200, a1, a2, 0, 0) recovered complete:
 *       40F61C: li   $a0, 0xC8            ; arg0 = 200
 *       40F620: move $a1, $v0 (=orig a0)  ; arg1
 *       40F618: move $a2, $a1 (=orig a1)  ; arg2
 *       40F614: move $a3, $zero           ; arg3 = 0
 *       40F628: sw   $zero, 0x24+var_14($sp) ; arg4 (sp+0x10) = 0  [delay slot]
 *   - Sink symbol: 43AD90.asm carries ".extern sprintf" (decompile returned
 *     None). sprintf is the imported libc endpoint (callees: none), so it is
 *     bound through <stdio.h> rather than redefined -- no fake body is
 *     substituted for the sink.
 *
 * All branch order, fallthrough, buffer layout (char s[4100] at sp+0x28),
 * source propagation and sink-argument construction are preserved verbatim
 * from the decompilation (including the unbalanced quote in the 500-path
 * envelope literal, which is present in the original image).
 */

#include <stdio.h>

/*
 * 0x40f290 -- SOAP response builder.
 * Callers: 0x40f434, 0x40f468, 0x40f49c, 0x40f4d0, 0x40f504, 0x40f538,
 *          0x40f56c, 0x40f5a0, 0x40f5d4, 0x40f608, 0x40f7f8, 0x40f9c4,
 *          0x40fbc8, 0x40fdc4
 * Callees: sprintf (sink), printf, puts
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_647e5131a88c/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F290(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
  int v9;       /* $v0 */
  int v10;      /* $s3 */
  char *v11;    /* $a0 */
  int v12;      /* $v0 */
  int v13;      /* $v0 */
  char s[4100]; /* [sp+28h] [-1004h] BYREF */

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
 * 0x40f608 -- path entry.
 * Callers: none
 * Callees: 0x40f290
 */
int sub_40F608(const char *a1, const char *a2)
{
  sub_40F290(200, a1, a2, 0, 0);
  return 0;
}
