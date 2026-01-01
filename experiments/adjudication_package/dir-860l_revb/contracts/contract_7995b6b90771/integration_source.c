#include <stdint.h>
/*
 * Reconstruction of source-to-sink path:
 *   cgibin_print_http_status (0x4043bc) -> printf (0x44c52c)
 *
 * contract_id: contract_7995b6b90771
 *
 * Entry  : cgibin_print_http_status  (must_preserve)
 * Sink   : printf                    (external libc symbol, declared in <stdio.h>)
 * Link   : sub_41A390                (caller, linkable body)
 *
 * The four variadic `printf` callsites carry
 * visible_decompile_arg_count == required_arg_count == 2, so every required
 * variadic argument is already present in the decompiled calls and no argument
 * recovery gap remains.  Branch order, switch fallthrough (case 412 falls
 * through into the 413 body), and the multi-printf 200 sequence are preserved
 * verbatim from the disassembly at 4043BC.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_7995b6b90771/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_7995b6b90771/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
typedef unsigned char _BYTE;

/* Firmware data symbol used as the empty/default string operand. */
char byte_438760[1] = { 0 };

/*
 * Helpers reached by the link-only caller sub_41A390.  They do not touch the
 * source-to-sink dataflow of cgibin_print_http_status, so minimal linkable
 * bodies are provided.
 */
int xmldbc_ephp(int a1, int a2, const char *a3, void *a4)
{
  (void)a1;
  (void)a2;
  (void)a3;
  (void)a4;
  return 0;
}

int xmldbc_timer(int a1, int a2, const char *a3)
{
  (void)a1;
  (void)a2;
  (void)a3;
  return 0;
}

/*
 * func-name: cgibin_print_http_status
 * func-address: 0x4043bc
 */
int cgibin_print_http_status(intptr_t a1,  const char *a2,  const char *a3)
{
  if ( a1 == 404 )
    return puts("HTTP/1.1 404 Not Found\r\n\r");
  if ( a1 < 405 )
  {
    switch ( a1 )
    {
      case 301:
        return sink_hook_printf("HTTP/1.1 301 Moved Permanently\r\nLocation: %s\r\n\r\n", a3);
      case 401:
        return sink_hook_printf(
                 "HTTP/1.1 401 Unauthorized\r\n"
                 "Content-Type: text/html\r\n"
                 "\r\n"
                 "<html><head><title>UNAUTHORIZED</title></head><body><h1>UNAUTHORIZED</h1><p>%s</p></body></html>",
                 a3);
      case 200:
        sink_hook_printf("HTTP/1.1 200 OK\r\n\r\n<html><head><title>%s</title></head>", a2);
        sink_hook_printf("<body><h1>%s</h1>", a2);
        return sink_hook_printf("<p>%s</p></body></html>", a3);
    }
    return sink_hook_printf(
             "HTTP/1.1 400 Bad Request\r\n"
             "\r\n"
             "<html><head><title>BAD REQUEST</title></head><body><h1>BAD REQUEST</h1><p>%s</p></body></html>",
             a3);
  }
  switch ( a1 )
  {
    case 413:
      return sink_hook_printf(
               "HTTP/1.1 413 Request Entity Too Large\r\n"
               "\r\n"
               "<html><head><title>REQUEST ENTITY TOO LARGE</title></head><body><h1>REQUEST ENTITY TOO LARGE</h1><p>The m"
               "aximum acceptable content length is %s, but this request has %s</p></body></html>",
               a2,
               a3);
    case 415:
      return puts("HTTP/1.1 415 Unsupported Media Type\r\n\r");
    case 412:
      puts("HTTP/1.1 412 Precondition Failed\r\n\r");
      return sink_hook_printf(
               "HTTP/1.1 413 Request Entity Too Large\r\n"
               "\r\n"
               "<html><head><title>REQUEST ENTITY TOO LARGE</title></head><body><h1>REQUEST ENTITY TOO LARGE</h1><p>The m"
               "aximum acceptable content length is %s, but this request has %s</p></body></html>",
               a2,
               a3);
  }
  return sink_hook_printf(
           "HTTP/1.1 400 Bad Request\r\n"
           "\r\n"
           "<html><head><title>BAD REQUEST</title></head><body><h1>BAD REQUEST</h1><p>%s</p></body></html>",
           a3);
}

/*
 * func-name: sub_41A390
 * func-address: 0x41a390
 *
 * Caller of the entry function; reconstructed to keep the source-to-sink
 * reachability body linkable.  All control/data flow from the decompile
 * (label LABEL_28, SUBSCRIBE / NOTIFY request construction, error status
 * dispatch into cgibin_print_http_status) is retained.
 */
int sub_41A390(const char *a1)
{
  int v1;   // $v0
  int v2;   // $v0
  _BYTE *v4;          // [sp+38h]
  const char *v5;     // [sp+38h]
  int v6;             // [sp+3Ch]
  int v7;             // [sp+3Ch]
  int v8;             // [sp+40h]
  const char *v9;     // [sp+44h]
  const char *v10;    // [sp+48h]
  const char *v11;    // [sp+4Ch]
  const char *v12;    // [sp+50h]
  const char *v13;    // [sp+54h]
  int v14;            // [sp+58h]
  char *v15;          // [sp+5Ch]
  _BYTE v16[516];     // [sp+60h] BYREF

  v8 = 0;
  v9 = (const char *)firmfuzz_getenv("SERVER_ID");
  v10 = (const char *)firmfuzz_getenv("HTTP_SID");
  v4 = (_BYTE *)firmfuzz_getenv("HTTP_CALLBACK");
  v11 = (const char *)firmfuzz_getenv("HTTP_TIMEOUT");
  v12 = (const char *)firmfuzz_getenv("HTTP_NT");
  v13 = (const char *)firmfuzz_getenv("REMOTE_ADDR");
  if ( v10 )
  {
    if ( v4 || v12 )
    {
      v8 = 400;
      goto LABEL_28;
    }
    if ( !strcasecmp(v11, "Second-infinite") )
    {
      sprintf(
        (char *)v16,
        "%s\nMETHOD=SUBSCRIBE\nINF_UID=%s\nSERVICE=%s\nSID=%s\nTIMEOUT=%d\nSHELL_FILE=%s/%s.sh",
        "/htdocs/upnp/run.NOTIFY.php",
        v9,
        a1,
        v10,
        0,
        "/var/run",
        a1);
    }
    else
    {
      if ( strncasecmp(v11, "Second-", 7) )
      {
        v8 = 400;
        goto LABEL_28;
      }
      v7 = atoi(v11 + 7);
      sprintf(
        (char *)v16,
        "%s\nMETHOD=SUBSCRIBE\nINF_UID=%s\nSERVICE=%s\nSID=%s\nTIMEOUT=%d\nSHELL_FILE=%s/%s.sh",
        "/htdocs/upnp/run.NOTIFY.php",
        v9,
        a1,
        v10,
        v7,
        "/var/run",
        a1);
    }
    xmldbc_ephp(0, 0, (const char *)v16, stdout);
  }
  else
  {
    if ( strcmp(v12, "upnp:event") || !v4 )
    {
      v8 = 412;
      goto LABEL_28;
    }
    if ( !strcasecmp(v11, "Second-infinite") )
    {
      v6 = 0;
    }
    else
    {
      if ( strncasecmp(v11, "Second-", 7) )
      {
        v8 = 400;
        goto LABEL_28;
      }
      v6 = atoi(v11 + 7);
    }
    v14 = strlen((const char *)v4);
    if ( v4[v14 - 1] == 62 )
      v4[v14 - 1] = 0;
    if ( *v4 == 60 )
      ++v4;
    if ( !strncmp((const char *)v4, "http://", 7) )
    {
      v5 = (const char *)v4 + 7;
      v15 = strchr(v5, 47);
      if ( v15 )
      {
        *v15 = 0;
        v1 = getpid();
        sprintf(
          (char *)v16,
          "%s\n"
          "METHOD=SUBSCRIBE\n"
          "INF_UID=%s\n"
          "SERVICE=%s\n"
          "HOST=%s\n"
          "URI=/%s\n"
          "TIMEOUT=%d\n"
          "REMOTE=%s\n"
          "SHELL_FILE=%s/%s_%d.sh",
          "/htdocs/upnp/run.NOTIFY.php",
          v9,
          a1,
          v5,
          (const char *)(v15 + 1),
          v6,
          v13,
          "/var/run",
          a1,
          v1);
        xmldbc_ephp(0, 0, (const char *)v16, stdout);
        fflush(stdout);
        v2 = getpid();
        sprintf((char *)v16, "NOTIFY:0:sh %s/%s_%d.sh", "/var/run", a1, v2);
        xmldbc_timer(0, 0, (const char *)v16);
      }
      else
      {
        v8 = 412;
      }
    }
    else
    {
      v8 = 412;
    }
  }
LABEL_28:
  if ( v8 > 0 )
    cgibin_print_http_status(v8, byte_438760, byte_438760);
  return 0;
}
