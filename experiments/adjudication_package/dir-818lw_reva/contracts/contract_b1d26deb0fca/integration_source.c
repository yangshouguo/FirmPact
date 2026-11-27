#include <stdint.h>
/*
 * Reconstruction of the source-to-sink path for contract_b1d26deb0fca.
 *
 *   entry : sub_40B280 (0x40b280)
 *   sink  : strcpy ((char *)(a1 + 256),  string) at 0x43aef8 (LABEL_22)
 *
 * The overflow point is the strcpy into (a1 + 256); `string` is derived from
 * the HTTP_COOKIE environment variable (parsed for a `uid=<value>` cookie) or
 * from the REMOTE_ADDR environment variable on the fallback path.
 *
 * String literals that IDA rendered as offsets into the `stream` global
 * (address 0x423C60) were recovered from the .rodata bytes:
 *     &stream._old_offset       (0x423CA0) = "HTTP_COOKIE"
 *     &stream._chain            (0x423C94) = "REMOTE_ADDR"
 *     (char *)&stream._offset+4 (0x423CB4) = "/var/session"
 *     &stream._unused2[36]      (0x423CF4) = "%s/%d"
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_b1d26deb0fca/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
typedef unsigned int  _DWORD;
typedef unsigned char _BYTE;

/* forward declaration: sobj_add_char() calls this before its definition */
int sub_4167F4(int a1);

/* ------------------------------------------------------------------------- */
/* sobj API (taint-closure callees on the path)                              */
/* ------------------------------------------------------------------------- */

/* 0x41763c */
_DWORD *sobj_new(void)
{
  _DWORD *result; // $v0

  result = malloc(0x18u);
  if ( result )
  {
    result[2] = 0;
    result[3] = 0;
    result[4] = 0;
    result[5] = 0;
    result[1] = (_DWORD)result;
    *result = (_DWORD)result;
  }
  return result;
}

/* 0x4166d0 */
void sobj_del(_DWORD *ptr)
{
  void *v2; // $a0

  if ( ptr )
  {
    v2 = (void *)ptr[5];
    if ( v2 )
      free(v2);
    free(ptr);
  }
}

/* 0x4164a4 */
int sobj_strcmp(intptr_t a1,  const char *a2)
{
  const char *v3; // $a0

  if ( !a1 )
    return -1;
  v3 = *(const char **)(a1 + 20);
  if ( !v3 )
    v3 = "";
  return strcmp(v3, a2);
}

/* 0x416a74 */
int sobj_add_char(_DWORD *a1, char a2)
{
  int v3;    // $v0
  int v4;    // $a0
  int result;// $v0
  int v6;    // $v1
  int v7;    // $a0
  char v8;   // [sp+1Bh] [-5h]

  if ( !a1 )
    return -1;
  if ( a1[3] == a1[4] )
  {
    v8 = a2;
    v3 = sub_4167F4((int)a1);
    a2 = v8;
    if ( v3 < 0 )
      return -1;
  }
  v4 = a1[4];
  result = 0;
  v6 = v4 + 1;
  *(_BYTE *)(a1[5] + v4) = a2;
  v7 = a1[5];
  a1[4] = v6;
  *(_BYTE *)(v7 + v6) = 0;
  return result;
}

/* 0x416670 */
int sobj_free(_DWORD *a1)
{
  int result; // $v0
  void *v3;   // $a0

  result = -1;
  if ( a1 )
  {
    v3 = (void *)a1[5];
    if ( v3 )
      free(v3);
    a1[2] = 0;
    result = 0;
    a1[5] = 0;
    a1[3] = 0;
    a1[4] = 0;
  }
  return result;
}

/* 0x416204 */
const char *sobj_get_string(intptr_t a1)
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

/* 0x4167f4 */
int sub_4167F4(intptr_t a1)
{
  void *v2;    // $a0
  int v3;      // $a1
  int result;  // $v0

  if ( !a1 )
    return -1;
  v2 = *(void **)(a1 + 20);
  if ( v2 )
  {
    v3 = *(_DWORD *)(a1 + 12);
    *(_DWORD *)(a1 + 12) = v3 + 32;
    *(_DWORD *)(a1 + 20) = (_DWORD)realloc(v2, v3 + 33);
  }
  else
  {
    *(_DWORD *)(a1 + 12) = 32;
    *(_DWORD *)(a1 + 20) = (_DWORD)malloc(0x21u);
  }
  result = 0;
  if ( !*(_DWORD *)(a1 + 20) )
    return -1;
  return result;
}

/* ------------------------------------------------------------------------- */
/* Entry function of the source-to-sink path                                 */
/* ------------------------------------------------------------------------- */

/* 0x40b280 */
int sub_40B280(intptr_t a1)
{
  void *v2;      // $s1
  char *v3;      // $v0
  void *v4;      // $s2
  char *v5;      // $s3
  int v6;        // $s0
  int v7;        // $a1
  void *v8;      // $a0
  char *string;  // $v0
  int v11;       // [sp+18h] [-8h]

  v2 = (void *)sobj_new();
  v4 = (void *)sobj_new();
  v3 = firmfuzz_getenv("HTTP_COOKIE");           /* &stream._old_offset @ 0x423CA0 */
  v5 = v3;
  if ( !v2 || !v4 || !v3 )
  {
LABEL_21:
    string = firmfuzz_getenv("REMOTE_ADDR");     /* &stream._chain @ 0x423C94 */
    goto LABEL_22;
  }
  v6 = 0;
  while ( 1 )
  {
    v7 = *v5;
    if ( !*v5 )
      break;
    ++v5;
    if ( v6 == 1 )
    {
LABEL_11:
      if ( v7 == 59 )
      {
        v6 = 0;
      }
      else
      {
        v6 = 2;
        if ( v7 != 61 )
        {
          v6 = 1;
          v8 = v2;
          goto LABEL_16;
        }
      }
    }
    else if ( v6 < 2 )
    {
      if ( v7 != 32 )
      {
        v11 = v7;
        sobj_free(v2);
        sobj_free(v4);
        v7 = v11;
        goto LABEL_11;
      }
    }
    else if ( v6 == 2 )
    {
      v8 = v4;
      if ( v7 == 59 )
        v6 = 3;
      else
LABEL_16:
        sobj_add_char(v8, v7);
    }
    else
    {
      if ( !sobj_strcmp((int)v2, "uid") )
        goto LABEL_28;
      v6 = 0;
    }
  }
  if ( sobj_strcmp((int)v2, "uid") )
    goto LABEL_21;
LABEL_28:
  string = (char *)sobj_get_string((int)v4);
LABEL_22:
  strcpy((char *)(a1 + 256), string);
  if ( v2 )
    sobj_del(v2);
  if ( v4 )
    sobj_del(v4);
  return 0;
}

/* ------------------------------------------------------------------------- */
/* Caller context (must_define, link-only).                                  */
/*                                                                           */
/* authenticationcgi_main invokes sub_40B280 twice; the body below is        */
/* reconstructed from its decompile so that the call into the sink path      */
/* (and the surrounding request parsing / session handling) is preserved     */
/* rather than replaced by a fake-success stub.                              */
/* ------------------------------------------------------------------------- */

/* Out-of-scope link-only callees / global referenced by authenticationcgi_main.
 * These symbols are NOT on the bounded source-to-sink path (sub_40B280 -> strcpy).
 * They are defined here as minimal linkable bodies (not extern declarations) so
 * the reconstruction compiles and links. authenticationcgi_main itself is a
 * link-only must_define caller whose body is preserved above. */

void *dword_437CA0 = 0;

void           sub_40BD00(char *a1, int a2, int a3)  { (void)a1; (void)a2; (void)a3; }
unsigned int   sub_40B1D0(char *a1)                   { (void)a1; return 0; }
int            sub_40B634(void *a1, void *a2, int a3){ (void)a1; (void)a2; (void)a3; return 0; }
int            sub_40B4B8(void *a1, int a2, int a3, int a4)
                                                     { (void)a1; (void)a2; (void)a3; (void)a4; return 0; }
int            sub_40B850(int a1)                    { (void)a1; return 0; }
int            sub_40BAE8(int a1, int a2)            { (void)a1; (void)a2; return 0; }
int            get_cgdata_by_uid(void *a1, char *a2) { (void)a1; (void)a2; return 0; }
int            cgibin_parse_request(int a1, int a2, size_t a3)
                                                     { (void)a1; (void)a2; (void)a3; return 0; }
int            sub_40B750(void)                      { return 0; }
void           parse_uri(int a1, int a2)             { (void)a1; (void)a2; }
int            sub_40BE90(void)                      { return 0; }
void           login_antihacker(int a1)              { (void)a1; }
int            gen_cgfile(void *a1)                  { (void)a1; return 0; }
void           clean_cgfile(char *a1)                { (void)a1; }
int            sub_40BF24(void)                      { return 0; }
void           get_random_string(void *a1, int a2)   { (void)a1; (void)a2; }
void           hmac_md5(void *a1, size_t a2, const void *a3, size_t a4, void *a5)
                                                     { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; }
unsigned int   get_uptime(void)                      { return 0; }

/* 0x40c0f0 */
int authenticationcgi_main(int a1, char **a2)
{
  char *v3;              // $s1
  const char *string;    // $v0
  const char *v5;        // $v0
  unsigned int v6;       // $s0
  int v7;                // $a2
  char *v8;              // $s4
  int v9;                // $s5
  unsigned int v10;      // $s6
  int v11;               // $a3
  ssize_t v12;           // $v0
  int v13;               // $s1
  int v14;               // $v1
  char *v15;             // $s2
  const char *v16;       // $v0
  const char *v17;       // $v0
  int v18;               // $s4
  unsigned int *v19;     // $s2
  size_t v20;            // $v0
  size_t v21;            // $v0
  int v22;               // $a2
  int v23;               // $s5
  unsigned int *v24;     // $s2
  size_t v25;            // $v0
  int v26;               // $a2
  int v27;               // $v0
  char *v28;             // $v0
  const char *v29;       // $s2
  int v30;               // $s1
  unsigned int v31;      // $s5
  _BYTE v33[16];         // [sp+20h] [-111Ch] BYREF
  unsigned int v34[33];  // [sp+30h] [-110Ch] BYREF
  _DWORD s[58];          // [sp+B4h] [-1088h] BYREF
  char name[256];        // [sp+19Ch] [-FA0h] BYREF
  char v37[268];         // [sp+29Ch] [-EA0h] BYREF
  char v38[388];         // [sp+3A8h] [-D94h] BYREF
  char v39[512];         // [sp+52Ch] [-C10h] BYREF
  char v40[512];         // [sp+72Ch] [-A10h] BYREF
  char dest[1024];       // [sp+92Ch] [-810h] BYREF
  char v42[1028];        // [sp+D2Ch] [-410h] BYREF
  int v43;               // [sp+1130h] [-Ch]
  size_t v44;            // [sp+1134h] [-8h]

  v3 = firmfuzz_getenv("REQUEST_METHOD");
  dword_437CA0 = sobj_new();
  parse_uri((int)sub_40BE90, (int)"id");
  string = (const char *)sobj_get_string((int)dword_437CA0);
  strcpy(dest, string);
  dword_437CA0 = sobj_new();
  parse_uri((int)sub_40BE90, (int)"password");
  v5 = (const char *)sobj_get_string((int)dword_437CA0);
  strcpy(v42, v5);
  memset(s, 0, sizeof(s));
  memset(v38, 0, sizeof(v38));
  memset(v34, 0, sizeof(v34));
  v6 = sub_40B1D0(*a2);
  if ( !v3 )
  {
    v7 = 4;
LABEL_73:
    sub_40BD00(v38, (int)v34, v7);
    return 0;
  }
  if ( v6 == 1 || v6 == 3 )
  {
    v8 = firmfuzz_getenv("REMOTE_ADDR");         /* &stream._chain @ 0x423C94 */
    if ( sub_40B280((int)v39) < 0 )
      goto LABEL_17;
    v9 = sub_40B634(v37, &v39[256], v6);
    if ( v9 < 0 )
      goto LABEL_17;
    if ( *(int *)&v37[4] < 0 )
      goto LABEL_17;
    v10 = *(_DWORD *)v37;
    if ( v10 < get_uptime() )
      goto LABEL_17;
    if ( strcmp(v8, &v37[72]) )
      goto LABEL_17;
    *(_DWORD *)v37 = get_uptime() + 600;
    sub_40B4B8(v37, v9, 1, v6);
    if ( *(int *)&v37[4] < 0 )
      goto LABEL_17;
    if ( sub_40B280((int)v39) < 0 )
      goto LABEL_17;
    v11 = sub_40B634(v37, &v39[256], v6);
    if ( v11 < 0 )
      goto LABEL_17;
    if ( v6 == 1 )
      sprintf(name, "%s/%d", "/var/session", v11);          /* &stream._unused2[36] */
    else
      sprintf(name, "%s/webfa%d", "/var/session", v11);     /* (char *)&stream._offset + 4 */
    if ( unlink(name) < 0 )
LABEL_17:
      v7 = 11;
    else
      v7 = 10;
    goto LABEL_73;
  }
  if ( strcmp(v3, "GET") )
    goto LABEL_28;
  if ( !dest[0] )
  {
    if ( !v42[0] )
    {
      if ( v6 == 2 || sub_40BF24() >= 0 )
      {
        get_random_string(v34, 10);
        v13 = open("/proc/sys/kernel/random/uuid", 0);
        v12 = read(v13, &v34[16], 0x40u);
        v14 = 36;
        if ( v12 < 37 )
          v14 = v12;
        *((_BYTE *)&v34[16] + v14) = 0;
        close(v13);
        v7 = gen_cgfile(v34) < 0;
      }
      else
      {
        v7 = 13;
      }
      goto LABEL_73;
    }
LABEL_28:
    if ( strcmp(v3, "POST") )
    {
      v7 = 4;
      goto LABEL_73;
    }
    goto LABEL_29;
  }
  if ( !v42[0] )
    goto LABEL_28;
LABEL_29:
  memset(v38, 0, sizeof(v38));
  if ( sub_40B280((int)v38) < 0 )
    goto LABEL_36;
  v15 = firmfuzz_getenv("REQUEST_METHOD");
  if ( !strcmp(v15, "GET") )
  {
    dword_437CA0 = sobj_new();
    parse_uri((int)sub_40BE90, (int)"id");
    v16 = (const char *)sobj_get_string((int)dword_437CA0);
    strcpy(v38, v16);
    dword_437CA0 = sobj_new();
    parse_uri((int)sub_40BE90, (int)"password");
    v17 = (const char *)sobj_get_string((int)dword_437CA0);
    strcpy(&v38[128], v17);
    goto LABEL_76;
  }
  if ( strcmp(v15, "POST")
    || (memset(v38, 0, 0x80u), cgibin_parse_request((int)sub_40B750, (int)v38, 0x1000u) < 0)
    || !v38[0]
    || !v38[128] )
  {
LABEL_36:
    v7 = 5;
    goto LABEL_73;
  }
LABEL_76:
  memset(v34, 0, sizeof(v34));
  if ( get_cgdata_by_uid(v34, &v38[256]) < 0 )
  {
    v7 = 6;
    goto LABEL_73;
  }
  if ( !v6 )
  {
    memset(v37, 0, sizeof(v37));
    *(_DWORD *)&v37[4] = (int)v38;
    if ( sub_40B850((int)v37) >= 0 )
    {
      sprintf(v39, "%s%s", v38, (const char *)&v34[16]);
      v18 = 0;
      v19 = (unsigned int *)v33;
      v20 = strlen(v39);
      v43 = *(_DWORD *)&v37[8];
      v44 = v20;
      v21 = strlen(*(const char **)&v37[8]);
      hmac_md5(v39, v44, (const void *)*(_DWORD *)&v37[8], v21, v33);
      do
      {
        v22 = *(_BYTE *)v19;
        v19 = (unsigned int *)((char *)v19 + 1);
        v18 += sprintf(&name[v18], "%02X", v22);
      }
      while ( v34 != v19 );
      if ( !strcmp(name, &v38[128]) )
      {
        *(_DWORD *)&v38[384] = *(_DWORD *)v37;
        goto LABEL_53;
      }
    }
    login_antihacker(-1);
LABEL_52:
    v7 = 3;
    goto LABEL_73;
  }
  if ( v6 == 2 )
  {
    if ( !fopen("/var/run/storage_account_root", "r") )
    {
      v7 = 12;
      goto LABEL_73;
    }
    memset(v39, 0, 0x10Cu);
    *(_DWORD *)&v39[4] = (int)v38;
    if ( sub_40BAE8((int)v39, (int)name) < 0 )
      goto LABEL_52;
    sprintf(v40, "%s%s", v38, (const char *)&v34[16]);
    v23 = 0;
    v24 = (unsigned int *)v33;
    v44 = strlen(v40);
    v25 = strlen(name);
    hmac_md5(v40, v44, name, v25, v33);
    do
    {
      v26 = *(_BYTE *)v24;
      v24 = (unsigned int *)((char *)v24 + 1);
      v23 += sprintf(&v37[v23], "%02x", v26);
    }
    while ( v34 != v24 );
    if ( strcmp(v37, &v38[128]) )
      goto LABEL_52;
    *(_DWORD *)&v38[384] = 0;
  }
LABEL_53:
  memset(v39, 0, 0x10Cu);
  *(_DWORD *)&v39[4] = (int)v38;
  if ( v6 == 2 )
  {
    v27 = sub_40BAE8((int)v39, (int)v37);
  }
  else
  {
    if ( v6 )
      goto LABEL_59;
    v27 = sub_40B850((int)v39);
  }
  if ( v27 < 0 )
  {
LABEL_70:
    v7 = 8;
    goto LABEL_73;
  }
  strcpy(v38, &v39[12]);
LABEL_59:
  v28 = firmfuzz_getenv("REMOTE_ADDR");          /* &stream._chain @ 0x423C94 */
  v29 = v28;
  if ( !v28 || !*v28 )
    goto LABEL_70;
  v30 = 1;
  memset(s, 0, sizeof(s));
  while ( sub_40B4B8(s, v30, 0, v6) >= 0 )
  {
    v31 = s[0];
    ++v30;
    if ( v31 < get_uptime() )
    {
      --v30;
      break;
    }
    if ( v30 == 129 )
      goto LABEL_68;
  }
  memset(s, 0, sizeof(s));
  strncpy((char *)&s[2], &v38[256], 0x40u);
  strncpy((char *)&s[22], v38, 0x80u);
  strncpy((char *)&s[18], v29, 0x10u);
  s[0] = get_uptime() + 600;
  s[1] = *(_DWORD *)&v38[384];
  sub_40B4B8(s, v30, 1, v6);
  clean_cgfile((char *)&s[2]);
  if ( v30 == -1 )
  {
LABEL_68:
    v7 = 14;
    goto LABEL_73;
  }
  if ( v30 == -2 )
    goto LABEL_70;
  sub_40BD00(v38, (int)v34, 2);
  login_antihacker(0);
  return 0;
}
