/*
 * Reconstructed source-to-sink slice.
 *
 * contract_id : contract_7afcafdfe045
 * entry       : sub_40F4D0 (0x40f4d0)
 * sink        : sprintf   (0x43ad90)
 *
 * Path: sub_40F4D0 -> sub_40F290 -> sprintf
 *
 * sub_40F290 builds a UPnP/SOAP HTTP response body into the stack buffer
 * `s` using successive sprintf() calls; the incoming strings a2..a5 are
 * attacker-controlled and are written without length bounds, so the sink
 * is the sprintf() call writing into `s`.  All control flow, buffer
 * indexing and sink-argument construction are preserved verbatim.
 */

#include <stdio.h>
#include <stdarg.h>

/* Forward declaration of the on-path callee. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_7afcafdfe045/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F290(int a1, const char *a2, const char *a3, const char *a4, const char *a5);

/*
 * Sink: sprintf (0x43ad90)
 *
 * IDA could not decompile this symbol (it is the imported C-library
 * formatter).  Its observable semantics are "format the variadic
 * arguments according to `format` into the caller supplied buffer `s`
 * and return the number of bytes written".  The faithful reconstruction
 * is the standard varargs forwarding to vsprintf, which preserves the
 * unbounded write into `s` that makes this the sink.
 */
#undef sprintf
int sprintf(char *s, const char *format, ...)
{
  va_list ap;
  int n;

  va_start(ap, format);
  n = vsprintf(s, format, ap);
  va_end(ap);
  return n;
}

/*
 * Entry function (0x40f4d0)
 *
 * Recovered call: sub_40F290(200, a1, a2, 0, 0)
 * ABI evidence (40F4D0.asm):
 *   move $v0, $a0      ; v0 = a1
 *   move $a3, $zero    ; 4th arg (a4) = 0
 *   move $a2, $a1      ; 3rd arg (a3) = a2
 *   li   $a0, 0xC8     ; 1st arg = 200
 *   move $a1, $v0      ; 2nd arg = original a1
 *   sw   $zero, stack  ; 5th arg = 0
 * Five arguments required; all recovered.
 */
int sub_40F4D0(const char *a1, const char *a2)
{
  sub_40F290(200, a1, a2, 0, 0);
  return 0;
}

/*
 * On-path callee (0x40f290)
 *
 * Reconstructed from the decompiler output.  `s` is a 4100-byte stack
 * buffer; a1 selects the 200 / 500 response branch, a2..a5 are the
 * attacker-controlled SOAP action name, namespace and payload values.
 */
int sub_40F290(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
  int v9;                  // $v0
  int v10;                 // $s3
  char *v11;               // $a0
  int v12;                 // $v0
  int v13;                 // $v0
  char s[4100];            // [sp+28h] [-1004h] BYREF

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
