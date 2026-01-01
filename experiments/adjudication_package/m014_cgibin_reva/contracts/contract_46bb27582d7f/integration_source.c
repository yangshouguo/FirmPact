/*
 * Reconstruction for contract_46bb27582d7f
 *
 * Source-to-sink path:
 *     sub_40FB14 (entry)  ->  sub_40F8A0  ->  sprintf (sink)
 *
 * entry_function: sub_40FB14
 * sink_function:  sprintf   (libc, declared via <stdio.h>)
 * mode:           generate
 *
 * Both in-path internal functions are given real bodies reconstructed from
 * their IDA decompilation, preserving control flow, branch order, string
 * literals, source propagation (a1/a2), argument construction, and the
 * variadic sink callsites.
 *
 * - sub_40FB14 is a thin forwarder: it propagates a1/a2 into the carrier
 *   sub_40F8A0 (as its 2nd/3rd arguments) with status 200 and two NULL
 *   trailing arguments.
 * - sub_40F8A0 builds the SOAP response (200) or SOAP fault (500) body into
 *   a local buffer via successive sprintf calls, then emits the HTTP headers
 *   and the accumulated body.
 */

#include <stdio.h>

/* --------------------------------------------------------------------- */
/* order 1: sub_40F8A0 @ 0x40f8a0                                        */
/* must_preserve: true  -- carries the strings to the sprintf sink       */
/* --------------------------------------------------------------------- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_46bb27582d7f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_40F8A0(int a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
    int v9;      /* $v0 */
    int v10;     /* $s3 */
    char *v11;   /* $a0 */
    int v12;     /* $v0 */
    int v13;     /* $v0 */
    char s[4100]; /* [sp+28h] [-1004h] BYREF */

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
    return sink_hook_printf(s);
}

/* --------------------------------------------------------------------- */
/* order 0: sub_40FB14 @ 0x40fb14  (entry function)                      */
/* must_preserve: true  -- forwards a1/a2 into the sink carrier          */
/* --------------------------------------------------------------------- */
int sub_40FB14(const char *a1, const char *a2)
{
    sub_40F8A0(200, a1, a2, 0, 0);
    return 0;
}
