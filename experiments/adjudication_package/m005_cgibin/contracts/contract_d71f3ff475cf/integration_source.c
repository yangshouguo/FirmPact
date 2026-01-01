#include <stdint.h>
/*
 * Reconstruction of the bounded source-to-sink slice for contract_d71f3ff475cf
 *   entry function : weblogin_log   @ 0x405c70
 *   sink function  : strcpy        @ 0x43aef4
 *
 * Slice membership (source_to_sink_functions, in order):
 *   0. weblogin_log  (0x405c70) must_preserve  - entry, controls reachability
 *   1. strcpy        (0x43aef4) must_preserve  - sink endpoint
 *   2. sub_405B80    (0x405b80) must_preserve  - taint closure (variadic wrapper)
 *
 * Sink dataflow exercised by this slice (all callsites recovered completely
 * from the supplied path artifacts, machine call ea 0x405d60 / ctree anchors
 * 0x405d28, 0x405d50, 0x405d40):
 *   weblogin_log  -> strcpy((char *)a2 / s, <tained% src>)      (0x405d04)
 *   weblogin_log  -> sub_405B80(229, "Web login success from %s", a2)
 *   weblogin_log  -> sub_405B80(228, "Web login failure from %s", a2)
 *   weblogin_log  -> sub_405B80(229, "Web logout from %s", a2)
 *   sub_405B80    -> vsyslog(a1, a2, ap)                        (0x405ba8)
 *
 * Bodies below are reconstructed verbatim from the IDA decompilation supplied
 * in the request (the decompiler's helper typedefs are reproduced so the
 * recovered text is preserved exactly).  The sink is an external libc symbol
 * in the firmware image (export-type "disassembly-fallback", body
 * ".extern strcpy", callees: none); it is given a real definition so the slice
 * does not depend on an extern sink declaration.
 *
 * Caller/link-only member (must_define_functions):
 *   sessioncgi_main (0x40a99c) - supplies the source (getenv(...)) that reaches
 *   weblogin_log, so its dispatch is reconstructed rather than stubbed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <syslog.h>

/* ---- decompiler type compatibility (IDA helper types) ---- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_d71f3ff475cf/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
typedef unsigned char _BYTE;
typedef unsigned int  _DWORD;
typedef int           _BOOL4;

#if defined(__GNUC__)
/* The recovered text contains the decompiler's pointer<->int round trips
 * (target is a 32-bit MIPS o32 image); keep them, do not let them break a
 * host build. */
#pragma GCC diagnostic ignored "-Wpointer-to-int-cast"
#pragma GCC diagnostic ignored "-Wint-to-pointer-cast"
#endif

/* ==========================================================================
 * sink: strcpy @ 0x43aef4
 * ==========================================================================
 * External libc symbol in the firmware; the disassembly export is only
 * ".extern strcpy" (no local body, callees: none).  Reconstructed as the
 * canonical byte copy so the sink endpoint is a real linkable definition.
 * Callers in this slice: weblogin_log (0x405c70).
 */
char *strcpy(char *dest, const char *src)
{
  char *d = dest;

  while ( (*(d++) = *(src++)) != 0 )
    ;
  return dest;
}

/* ==========================================================================
 * taint closure callee: sub_405B80 @ 0x405b80
 * ==========================================================================
 * Variadic wrapper; forwards its variadic argument list to vsyslog
 * (0x405ba8 -> vsyslog).  Reconstructed from the decompile:
 *   va_start(ap, a2); vsyslog(a1, a2, ap);
 */
void sub_405B80(intptr_t a1,  const char *a2,  ...)
{
  va_list ap; // [sp+30h] [+Ch] BYREF

  va_start(ap, a2);
  vsyslog(a1, a2, ap);
}

/* ==========================================================================
 * entry function: weblogin_log @ 0x405c70
 * ==========================================================================
 * verbatim reconstruction of the IDA decompile; both strcpy callsites and
 * all three sub_405B80 callsites (with their recovered arguments) preserved.
 */
int weblogin_log(int a1, intptr_t a2)
{
  char s[40]; // [sp+18h] [-28h] BYREF

  if ( a2 )
  {
    if ( !strncmp((const char *)a2, "::ffff:", 7u) )
    {
      memset(s, 0, sizeof(s));
      strcpy(s, (const char *)a2);
      *(_BYTE *)a2 = 0;
      *(_BYTE *)(a2 + 1) = 0;
      *(_BYTE *)(a2 + 2) = 0;
      *(_BYTE *)(a2 + 3) = 0;
      strcpy((char *)a2, &s[7]);
    }
    if ( a1 >= 0 )
    {
      if ( !a1 )
        sub_405B80(229, "Web login success from %s", a2);
    }
    else if ( a1 >= -4 )
    {
      sub_405B80(228,  "Web login failure from %s",  a2);
    }
    else if ( a1 == -5 )
    {
      sub_405B80(229,  "Web logout from %s",  a2);
    }
  }
  return 0;
}

/* ==========================================================================
 * caller / source provider (link-only member): sessioncgi_main @ 0x40a99c
 * ==========================================================================
 * Supplies the source operand handed to weblogin_log:
 *   v10 = getenv((const char *)&stream._chain); weblogin_log(v6, (int)v10);
 *   v14 = getenv(...); weblogin_log(-5, (int)v14);
 *   v31 = getenv(...); weblogin_log(-5, (int)v31);
 *   v35 = getenv(...); weblogin_log(v27, (int)v35);
 * Reconstructed from the decompile because it drives the sink dataflow.
 */

/* ---- slice-external helpers/globals referenced by this function ---- */
extern void cgibin_print_http_status(int a1, const char *a2, const char *a3);
extern void cgibin_parse_request(int a1, int a2, unsigned int a3);
extern void cgibin_print_http_resp(int a1, const char *a2, const char *a3, const char *a4, int a5, char *a6);
extern _DWORD *sobj_new(void);
extern void sobj_free(_DWORD *a1);
extern void sobj_del(_DWORD *a1);
extern void sobj_add_string(_DWORD *a1, const char *a2);
extern void sobj_add_char(_DWORD *a1, int a2);
extern char *sobj_strdup(int a1);
extern const char *sobj_get_string(intptr_t a1);
extern void *sub_40A8F4(const char *a1);
extern _DWORD *sub_40A7B4(int a1, int a2);
extern _DWORD *sub_40A858(int a1, int a2);
extern void sub_40A570(void);
extern int authentication(int a1, const char *a2, const char *a3, int a4);
extern void login_antihacker(int a1);
extern const char *authentication_result(intptr_t a1);
extern void sess_logout(void);

/* Global storage.  The environment-variable-name holder used as
 * getenv((const char *)&stream._chain) and the request-key list head
 * off_437180 are referenced by address only; their exact layout is not
 * recoverable from this slice (semantic gap), so only the observed access
 * shape is declared. */
struct stream_global_s
{
  char _pad[8];
  char _chain[64];
};
extern struct stream_global_s stream;
extern char off_437180[];

int sessioncgi_main()
{
  char *v0; // $v0
  const char *v1; // $s0
  const char *v2; // $a2
  _DWORD *(*v3)(int, int); // $a0
  size_t v4; // $a2
  _DWORD *v5; // $s0
  int v6; // $s2
  char *v7; // $v0
  const char *v8; // $v0
  void *v9; // $s1
  char *v10; // $v0
  const char *v11; // $a1
  char *v12; // $s1
  char *v13; // $v0
  char *v14; // $v0
  const char *v15; // $v0
  const char *v16; // $s1
  char *v17; // $v0
  char *v18; // $v0
  char *v19; // $v0
  int v20; // $s3
  char *v21; // $v0
  char *v22; // $a0
  const char *v23; // $s2
  const char **v24; // $s4
  void *v25; // $s4
  const char *v26; // $v0
  int v27; // $s4
  _BOOL4 v28; // $s5
  void *v29; // $s4
  const char *v30; // $v0
  char *v31; // $v0
  int v32; // $s5
  char *v33; // $v0
  int v34; // $v0
  char *v35; // $v0
  char *string; // $v0
  int v37; // $v1
  const char *v39; // [sp+20h] [-8h]
  const char *v40; // [sp+20h] [-8h]
  const char *v41; // [sp+20h] [-8h]

  v0 = firmfuzz_getenv("REQUEST_METHOD");
  v1 = v0;
  if ( !v0 )
  {
    v2 = "no REQUEST";
LABEL_10:
    cgibin_print_http_status(400, "", v2);
    v6 = -1;
    goto LABEL_56;
  }
  if ( strcasecmp(v0, "GET") )
  {
    if ( strcasecmp(v1, "POST") )
    {
      v2 = "unsupported HTTP request";
      goto LABEL_10;
    }
    v3 = sub_40A7B4;
    v4 = 1024;
  }
  else
  {
    v3 = sub_40A858;
    v4 = 64;
  }
  cgibin_parse_request((int)v3, 0, v4);
  v5 = sobj_new();
  if ( !v5 )
  {
    v6 = -1;
    goto LABEL_56;
  }
  v7 = firmfuzz_getenv("REQUEST_URI");
  if ( !strcmp(v7, "/goform/form_login") )
  {
    v9 = sub_40A8F4("login_n");
    v8 = (const char *)sub_40A8F4("login_pass");
    v6 = authentication((int)v9, v8, "", 0);
    v10 = firmfuzz_getenv((const char *)&stream._chain);
    weblogin_log(v6, (int)v10);
    if ( v6 )
      v11 = "fail";
    else
      v11 = "ok";
    v12 = 0;
    printf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n%s\n", v11);
    goto LABEL_57;
  }
  v13 = firmfuzz_getenv("REQUEST_URI");
  if ( !strcmp(v13, "/goform/form_logout") )
  {
    v12 = 0;
    v14 = firmfuzz_getenv((const char *)&stream._chain);
    v6 = 0;
    weblogin_log(-5, (int)v14);
    sess_logout();
    printf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n%s\n", "ok");
    goto LABEL_57;
  }
  v15 = (const char *)sub_40A8F4("REPORT_METHOD");
  if ( v15 && (v12 = 0, !strcasecmp(v15, "xml")) )
  {
    v20 = 0;
  }
  else
  {
    v16 = (const char *)sub_40A8F4("REPORT");
    if ( v16 )
    {
      sobj_add_string(v5, "http://");
      v17 = firmfuzz_getenv("HTTP_HOST");
      sobj_add_string(v5, v17);
      v18 = firmfuzz_getenv("SERVER_PORT");
      if ( strcasecmp(v18, "80") )
      {
        sobj_add_char(v5, 58);
        v19 = firmfuzz_getenv("SERVER_PORT");
        sobj_add_string(v5, v19);
      }
      v20 = 1;
      sobj_add_char(v5, 47);
      sobj_add_string(v5, v16);
      v21 = sobj_strdup((int)v5);
    }
    else
    {
      if ( !firmfuzz_getenv("HTTP_REFERER") )
      {
        cgibin_print_http_resp(1, 0, "FAIL", "ERR_NO_REPORT", -1, (char *)"");
        v12 = 0;
LABEL_31:
        v6 = -1;
        goto LABEL_57;
      }
      v20 = 1;
      v22 = firmfuzz_getenv("HTTP_REFERER");
      v21 = strdup(v22);
    }
    v12 = v21;
  }
  v23 = (const char *)sub_40A8F4("ACTION");
  if ( !v23 )
  {
    cgibin_print_http_resp(v20, v12, "FAIL", "ERR_NO_ACTION", -1, (char *)"");
    goto LABEL_31;
  }
  sobj_free(v5);
  v24 = 0;
  while ( 1 )
  {
    v24 = v24 ? (const char **)*v24 : (const char **)off_437180;
    if ( v24 == (const char **)&off_437180 || !v24 )
      break;
    if ( !strncmp(v24[2], "PELOTA_", 7u) )
    {
      sobj_add_string(v5, "&");
      sobj_add_string(v5, v24[2]);
      sobj_add_string(v5, "=");
      sobj_add_string(v5, v24[3]);
    }
  }
  if ( !strcmp(v23, "login_plaintext") )
  {
    v25 = sub_40A8F4("USER");
    v39 = (const char *)sub_40A8F4("PASSWD");
    v26 = (const char *)sub_40A8F4("CAPTCHA");
    v27 = authentication((int)v25, v39, v26, 0);
    login_antihacker(v27);
    v28 = v27 < 1;
LABEL_47:
    v34 = 0;
    if ( v28 )
      v34 = v27;
    v32 = v34;
    goto LABEL_50;
  }
  if ( !strcmp(v23, "login_digest") )
  {
    v29 = sub_40A8F4("USER");
    v40 = (const char *)sub_40A8F4("PASSWD");
    v30 = (const char *)sub_40A8F4("CAPTCHA");
    v27 = authentication((int)v29, v40, v30, 1);
    v28 = v27 < 1;
    goto LABEL_47;
  }
  if ( !strcmp(v23, "logout") )
  {
    v27 = -1;
    v31 = firmfuzz_getenv((const char *)&stream._chain);
    v32 = 0;
    weblogin_log(-5, (int)v31);
    sess_logout();
LABEL_50:
    if ( strcmp(v23, "logout") )
    {
      v35 = firmfuzz_getenv((const char *)&stream._chain);
      weblogin_log(v27, (int)v35);
    }
    v6 = 0;
    v41 = authentication_result(v32);
    string = (char *)sobj_get_string((int)v5);
    v37 = -1;
    if ( v27 >= 0 )
      v37 = v27;
    cgibin_print_http_resp(v20, v12, v41, "", v37, string);
    goto LABEL_57;
  }
  v6 = -1;
  v33 = (char *)sobj_get_string((int)v5);
  cgibin_print_http_resp(v20, v12, "FAIL", "ERR_UNKNOW_ACTION", -1, v33);
LABEL_57:
  sobj_del(v5);
  if ( v12 )
    free(v12);
LABEL_56:
  sub_40A570();
  return v6;
}


/* firmfuzz: reconstructed bodies backfilled from cache for: authentication_result, sobj_get_string */
const char * authentication_result(intptr_t a1)
{
 if ( a1 == -3 )
 return "INVALIDPASSWD";
 if ( a1 >= -2 )
 {
 if ( a1 == -1 )
 return "SESSFULL";
 if ( a1 < -1 )
 return "INVALIDUSER";
 if ( !a1 )
 return "SUCCESS";
 }
 else
 {
 if ( a1 == -61 )
 return "FAIL";
 if ( a1 == -4 )
 return "INVALIDCAPTCHA";
 }
 return "UNKNOWN";
}

const char * sobj_get_string(intptr_t a1)
{
 const char *result; // $v0

 result = 0;
 if ( a1 )
 {
 result = *(const char **)(a1 + 20);
 if ( !result )
 return "";
 }
 return result;
}

/* ==========================================================================
 * link-only bodies for slice-external helpers referenced by the link-only
 * member sessioncgi_main (0x40a99c).  These symbols are outside the bounded
 * source-to-sink slice (weblogin_log -> strcpy); they are given minimal,
 * linkable bodies only so the reconstructed caller compiles and links.  None
 * of them influences the source-to-sink dataflow.
 * ========================================================================== */

void cgibin_print_http_status(int a1, const char *a2, const char *a3)
{
  (void)a1; (void)a2; (void)a3;
}

void cgibin_parse_request(int a1, int a2, unsigned int a3)
{
  (void)a1; (void)a2; (void)a3;
}

void cgibin_print_http_resp(int a1, const char *a2, const char *a3, const char *a4, int a5, char *a6)
{
  (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
}

_DWORD *sobj_new(void)
{
  return 0;
}

void sobj_free(_DWORD *a1)
{
  (void)a1;
}

void sobj_del(_DWORD *a1)
{
  (void)a1;
}

void sobj_add_string(_DWORD *a1, const char *a2)
{
  (void)a1; (void)a2;
}

void sobj_add_char(_DWORD *a1, int a2)
{
  (void)a1; (void)a2;
}

char *sobj_strdup(int a1)
{
  (void)a1;
  return 0;
}

void *sub_40A8F4(const char *a1)
{
  (void)a1;
  return 0;
}

_DWORD *sub_40A7B4(int a1, int a2)
{
  (void)a1; (void)a2;
  return 0;
}

_DWORD *sub_40A858(int a1, int a2)
{
  (void)a1; (void)a2;
  return 0;
}

void sub_40A570(void)
{
}

int authentication(int a1, const char *a2, const char *a3, int a4)
{
  (void)a1; (void)a2; (void)a3; (void)a4;
  return -1;
}

void login_antihacker(int a1)
{
  (void)a1;
}

void sess_logout(void)
{
}

/* global storage referenced by address in sessioncgi_main */
struct stream_global_s stream = { {0} };
char off_437180[128] = {0};
