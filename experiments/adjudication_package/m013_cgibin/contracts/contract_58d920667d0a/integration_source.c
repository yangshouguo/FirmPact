/*
 * Reconstruction for contract_58d920667d0a
 *   entry_function : sub_4064EC (0x4064EC)
 *   sink_function  : sub_4061E8 (0x4061E8)
 *
 * Reconstructed from IDA decompilation (decompile_content inlined in the
 * structured request). Assembly was consulted only to resolve a decompiler
 * endianness/typing artifact in MD5Final's output-encode loop (0x417C9C).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <unistd.h>

/* The MD5 transform (sub_416DBC) reproduces IDA's `(A & B | C & D)` style
 * expressions verbatim; C precedence makes them `((A&B)|(C&D))`.  Silence the
 * clang/gcc precedence warning so the reconstructed transform stays a faithful
 * copy of the decompilation. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_58d920667d0a/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#if defined(__clang__)
#pragma clang diagnostic ignored "-Wbitwise-op-parentheses"
#elif defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wparentheses"
#endif

/* ---- IDA-flavoured scalar aliases ---- */
typedef unsigned char _BYTE;
typedef unsigned int  _DWORD;
typedef int           _BOOL4;

#define __CFADD__(a, b) ((unsigned int)(a) + (unsigned int)(b) < (unsigned int)(a))
#define BYTE1(x)  ((unsigned char)(((unsigned int)(x)) >> 8))
#define BYTE2(x)  ((unsigned char)(((unsigned int)(x)) >> 16))
#define BYTE3(x)  ((unsigned char)(((unsigned int)(x)) >> 24))
#define HIBYTE(x) BYTE3(x)
#define HIWORD(x) ((unsigned short)(((unsigned int)(x)) >> 16))
/* IDA 64-bit access macros (little-endian), used for the v3 match counter. */
#define LODWORD(x) (*(unsigned int *)&(x))
#define HIDWORD(x) (*(((unsigned int *)&(x)) + 1))

/* ---- globals referenced by the on-path functions ---- */
char *ptr;                /* 0x433DF0-area file path set by the caller of the entry */
char byte_433DF0[128];    /* image_sign string, snprintf/fgets target (0x433DF0)     */

/* Standard MD5 padding constant (0x433470): 0x80 followed by zeros. */
static const unsigned char unk_433470[64] = { 0x80 };

/* 12-byte seama record header (magic | reserved | metalen | datalen). */
typedef struct seama_hdr
{
  int            magic;     /* +0  */
  unsigned short reserved;  /* +4  */
  unsigned short metalen;   /* +6  */
  unsigned int   datalen;   /* +8  */
} seama_hdr;

/* ---- sobj string-buffer object (24-byte header) ---- */
typedef struct sobj
{
  struct sobj *f0;   /* +0  */
  struct sobj *f1;   /* +4  */
  int          f2;   /* +8  */
  int          cap;  /* +12 */
  int          len;  /* +16 */
  char        *buf;  /* +20 */
} sobj;

/* ---- prototypes ---- */
sobj *sobj_new(void);
void  sobj_del(sobj *p);
int   sobj_free(sobj *a1);
int   sobj_add_string(sobj *a1, const char *a2);
int   sobj_get_length(sobj *a1);
char *sobj_get_string(sobj *a1);
int   sobj_strchr(sobj *a1, int a2);
sobj *sobj_split(sobj *a1, unsigned int a2);
int   sub_414EA4(sobj *a1);

int   sub_4064EC(sobj *a1, int a2);
int   sub_4061E8(sobj *a1, const char *a2);
int   cgibin_verify_seamafile(FILE *a1, const char *a2);

int   MD5Init(void *a1);
bool  MD5Update(void *ctx, const void *data, unsigned int len);
_BYTE *MD5Final(void *a1, void *a2);
int  *sub_416DBC(int *a1, unsigned char *a2);

int   seama_file_check(char *a1, int a2);

/* ===================================================================== */
/* sub_4064EC : entry function (0x4064EC)                                */
/* ===================================================================== */
int sub_4064EC(sobj *a1, int a2)
{
  int v2;                 // $s0
  FILE *v3;               // $s2
  int v4;                 // $s6
  int v5;                 // $s7
  const char *string;     // $s5
  int v7;                 // $fp
  sobj *v8;              // $a0
  const char *v9;         // $a1
  size_t v10;             // $s0
  unsigned int v11;       // $s1
  int v12;                // $s3
  size_t v13;             // $s4
  size_t v14;             // $s3
  const char *v15;        // $v0
  const char *v16;        // $s0
  size_t v17;             // $v0
  const char *v18;        // $v0
  FILE *v19;              // $s3
  unsigned int v20;       // $s0
  size_t v21;             // $a2
  size_t v22;             // $v0
  FILE *v23;              // $s0
  size_t v24;             // $v0
  FILE *v25;              // $s0
  size_t v26;             // $v0
  size_t v27;             // $a2
  seama_hdr hdr;          // [sp+18h] header block read as 12 bytes
  fpos_t v32;             // [sp+24h] BYREF
  char s[128];            // [sp+34h] BYREF
  unsigned char v34[1028];// [sp+B4h] BYREF
  int v35;                // [sp+4B8h]
  void *v36;              // [sp+4BCh]
  int v37;                // [sp+4C0h]
  int v38;                // [sp+4C4h]
  int v39;                // [sp+4C8h]
  void *v40;              // [sp+4CCh]
  fpos_t *pos;            // [sp+4D0h]
  void *hptr;             // [sp+4D4h] (local `ptr`)
  void *v43;              // [sp+4D8h]

  v40 = (void *)sobj_new();
  v36 = (void *)sobj_new();
  if ( v40 && v36 )
  {
    v3 = 0;
    if ( sub_4061E8(a1, ptr) || (v3 = sink_hook_fopen(ptr, "r+")) != 0 )
    {
      pos = &v32;
      v39 = 0;
      v4 = 0;
      v38 = 0;
      v5 = 0;
      v37 = 0;
      string = 0;
      v35 = 0;
      v7 = 0;
      hptr = &hdr;
      v43 = v34;
      while ( v3 )
      {
        if ( feof(v3) )
          break;
        if ( ferror(v3) )
          break;
        fgetpos(v3, pos);
        if ( fread(hptr, 0xCu, 1u, v3) != 1 )
          break;
        v10 = hdr.metalen;
        if ( hdr.metalen >= 0x401u )
        {
          v8 = a1;
          v9 = "ERR_SEAMA_META_TOO_LARGE";
          goto LABEL_17;
        }
        v11 = hdr.datalen;
        if ( hdr.datalen && fread(v43, 1u, 0x10u, v3) != 16 )
        {
          v8 = a1;
          v9 = "ERR_SEAMA_CHECKSUM_ERR";
          goto LABEL_17;
        }
        v12 = 28;
        if ( v10 )
        {
          v13 = fread(v43, 1u, v10, v3);
          if ( v13 != v10 )
          {
            v8 = a1;
            v9 = "ERR_SEAMA_META_ERR";
            goto LABEL_17;
          }
          string = 0;
          if ( sobj_get_length(v36) )
            string = (const char *)sobj_get_string(v36);
          v4 = v39;
          v5 = v38;
          v7 = v37;
          v14 = 0;
          do
          {
            v16 = (char *)v43 + v14;
            v15 = (const char *)sobj_get_string(v40);
            if ( strcasecmp(v15, v16) )
            {
              if ( strcasecmp("noheader=1", v16) )
              {
                if ( strncasecmp("type=", v16, 5u) )
                {
                  if ( !strncasecmp("dev=", v16, 4u) )
                  {
                    v17 = v14 + 4;
                    if ( v11 )
                      string = (char *)v43 + v17;
                    else
                      sobj_add_string(v36, (char *)v43 + v17);
                  }
                }
                else if ( strcasecmp("type=firmware", v16) )
                {
                  if ( strcasecmp("type=devconf", v16) )
                  {
                    v4 = 0;
                    v5 = 0;
                  }
                  else if ( v11 )
                  {
                    ++v5;
                  }
                  else
                  {
                    ++v38;
                  }
                }
                else if ( v11 )
                {
                  ++v4;
                }
                else
                {
                  ++v39;
                }
              }
              else if ( v11 )
              {
                ++v7;
              }
              else
              {
                ++v37;
              }
            }
            v14 += strlen(v16) + 1;
          }
          while ( v14 < v13 );
          v12 = v13 + 28;
        }
        if ( v11 )
        {
          if ( a2 )
          {
            if ( a2 == 1 && v4 )
            {
              fclose(v3);
              sink_hook_rename(ptr, "/var/firmware.seama");
              sprintf(s, "%lu", (unsigned long)v11);
              v25 = sink_hook_fopen("/var/session/imagesize", "w+");
              if ( v25 )
              {
                v26 = strlen(s);
                fwrite(s, 1u, v26, v25);
                fclose(v25);
              }
              v35 = 1;
LABEL_87:
              v3 = 0;
              break;
            }
          }
          else if ( string && strcmp("/dev/mtdblock/1", string) )
          {
            if ( !v7 )
            {
              fsetpos(v3, &v32);
              v11 += v12;
            }
            v18 = string;
            if ( v5 )
              v18 = "/var/config.xml.gz";
            v19 = sink_hook_fopen(v18, "w+");
            v20 = v11;
            while ( v20 && !feof(v3) && !ferror(v3) )
            {
              v21 = v20;
              ++v35;
              if ( v20 >= 0x401 )
                v21 = 1024;
              v22 = fread(v34, 1u, v21, v3);
              v20 -= v22;
              if ( v19 )
                fwrite(v34, 1u, v22, v19);
            }
            if ( v19 )
              fclose(v19);
            if ( v5 )
            {
              system("devconf put -f /var/config.xml.gz");
              ++v35;
              sink_hook_unlink("/var/config.xml.gz");
            }
            fclose(v3);
            sprintf(s, "%lu", (unsigned long)v11);
            v23 = sink_hook_fopen("/var/session/configsize", "w+");
            if ( v23 )
            {
              v24 = strlen(s);
              fwrite(s, 1u, v24, v23);
              fclose(v23);
              v3 = 0;
              break;
            }
            goto LABEL_87;
          }
          do
          {
            if ( feof(v3) || ferror(v3) )
              break;
            v27 = v11;
            if ( v11 >= 0x401 )
              v27 = 1024;
            v11 -= fread(v43, 1u, v27, v3);
          }
          while ( v11 );
        }
      }
      v2 = 0;
      if ( !v35 )
      {
        sobj_add_string(a1, "ERR_INVALID_FILE");
        v2 = -1;
      }
    }
    else
    {
      v8 = a1;
      v9 = "ERR_FOPEN_FAIL";
LABEL_17:
      v2 = -1;
      sobj_add_string(v8, v9);
    }
  }
  else
  {
    sobj_add_string(a1, "sobj_new() error!");
    v2 = -1;
    v3 = 0;
  }
  if ( v40 )
    sobj_del(v40);
  if ( v36 )
    sobj_del(v36);
  if ( v3 )
    fclose(v3);
  return v2;
}

/* ===================================================================== */
/* sub_4061E8 : sink function (0x4061E8)                                 */
/* ===================================================================== */
int sub_4061E8(sobj *a1, const char *a2)
{
  void *v5;            // $s1
  void *v6;            // $s3
  int v7;              // $s0
  FILE *v8;            // $s2
  sobj *v9;           // $a0
  const char *v10;     // $a1
  int v11;             // $a1
  const char *string;  // $v0
  const char *v13;     // $v0
  const char *v14;     // $v0

  v5 = (void *)sobj_new();
  v6 = (void *)sobj_new();
  if ( !v5 || !v6 )
  {
    sobj_add_string(a1, "sobj_new() error!");
    v7 = -1;
    v8 = 0;
    goto LABEL_15;
  }
  v9 = a1;
  if ( a2 )
  {
    v8 = sink_hook_fopen(a2, "r+");
    if ( v8 )
    {
      sobj_add_string(v6, byte_433DF0);
      v11 = sobj_strchr(v6, 95);
      if ( v11 )
      {
        v5 = (void *)sobj_split(v6, v11);
        sobj_free(v5);
        sobj_add_string(v5, "signature=");
        string = sobj_get_string(v6);
        sobj_add_string(v5, string);
        sobj_add_string(v5, "_aLpHa");
      }
      v13 = (const char *)sobj_get_string(v5);
      v7 = 0;
      if ( cgibin_verify_seamafile(v8, v13) < 0 )
      {
        sobj_free(v5);
        sobj_add_string(v5, "signature=");
        sobj_add_string(v5, byte_433DF0);
        v14 = (const char *)sobj_get_string(v5);
        if ( cgibin_verify_seamafile(v8, v14) >= 0 )
        {
          v7 = 0;
        }
        else
        {
          sobj_add_string(a1, "ERR_INVALID_SEAMA");
          v7 = -1;
        }
      }
LABEL_15:
      if ( !v5 )
        goto LABEL_17;
      goto LABEL_16;
    }
    v9 = a1;
    v10 = "ERR_FOPEN_FAIL";
  }
  else
  {
    v10 = "ERR_NO_FILE";
  }
  v7 = -1;
  sobj_add_string(v9, v10);
  v8 = 0;
LABEL_16:
  sobj_del(v5);
LABEL_17:
  if ( v6 )
    sobj_del(v6);
  if ( v8 )
    fclose(v8);
  return v7;
}

/* ===================================================================== */
/* sobj helpers                                                          */
/* ===================================================================== */
void sobj_del(sobj *p)
{
  void *v2; // $a0

  if ( p )
  {
    v2 = (void *)p->buf;
    if ( v2 )
      free(v2);
    free(p);
  }
}

sobj *sobj_new(void)
{
  sobj *result; // $v0

  result = (sobj *)malloc(0x18u);
  if ( result )
  {
    result->f2 = 0;
    result->cap = 0;
    result->len = 0;
    result->buf = 0;
    result->f1 = result;
    result->f0 = result;
  }
  return result;
}

int sobj_free(sobj *a1)
{
  int result; // $v0
  void *v3;   // $a0

  result = -1;
  if ( a1 )
  {
    v3 = (void *)a1->buf;
    if ( v3 )
      free(v3);
    a1->f2 = 0;
    a1->buf = 0;
    a1->cap = 0;
    a1->len = 0;
    return 0;
  }
  return result;
}

int sobj_get_length(sobj *a1)
{
  int result; // $v0

  result = 0;
  if ( a1 )
    return a1->len;
  return result;
}

char *sobj_get_string(sobj *a1)
{
  char *v1; // $v1

  v1 = 0;
  if ( a1 )
  {
    v1 = a1->buf;
    if ( !v1 )
      return "";
  }
  return v1;
}

int sub_414EA4(sobj *a1)
{
  void *v2; // $a0
  int v3;   // $a1
  int v4;   // $v1

  if ( !a1 )
    return -1;
  v2 = a1->buf;
  if ( v2 )
  {
    v3 = a1->cap;
    a1->cap = v3 + 32;
    a1->buf = (char *)realloc(v2, v3 + 33);
  }
  else
  {
    a1->cap = 32;
    a1->buf = (char *)malloc(0x21u);
  }
  v4 = 0;
  if ( !a1->buf )
    return -1;
  return v4;
}

int sobj_add_string(sobj *a1, const char *a2)
{
  int v4;      // $v1
  size_t v5;   // $s1
  int v6;      // $v0
  int v7;      // $v1

  if ( !a1 )
    return -1;
  v4 = 0;
  if ( a2 )
  {
    v5 = strlen(a2);
    if ( v5 )
    {
      while ( 1 )
      {
        v7 = a1->len;
        if ( (unsigned int)(a1->cap - v7) >= v5 )
          break;
        v6 = sub_414EA4(a1);
        v4 = -1;
        if ( v6 < 0 )
          return v4;
      }
      strcpy((char *)(a1->buf + v7), a2);
      v4 = 0;
      a1->len += v5;
    }
    else
    {
      return 0;
    }
  }
  return v4;
}

sobj *sobj_split(sobj *a1, unsigned int a2)
{
  sobj *v4; // $s0
  sobj *v5; // $v1

  if ( !a1 )
    return 0;
  v4 = sobj_new();
  if ( !v4 )
    return 0;
  v5 = v4;
  if ( a2 < (unsigned int)a1->len )
  {
    if ( sobj_add_string(v4, (const char *)(a1->buf + a2)) >= 0 )
    {
      *(_BYTE *)(a1->buf + a2) = 0;
      a1->len = strlen(a1->buf);
      return v4;
    }
    else
    {
      sobj_del(v4);
      return 0;
    }
  }
  return v5;
}

int sobj_strchr(sobj *a1, int a2)
{
  const char *v2; // $s0
  int v3;         // $a0
  char *v4;       // $v0

  if ( !a1 )
    return -1;
  v2 = a1->buf;
  v3 = -1;
  if ( v2 )
  {
    v4 = strchr(v2, a2);
    v3 = v4 - v2;
    if ( !v4 )
      return -1;
  }
  return v3;
}

/* ===================================================================== */
/* cgibin_verify_seamafile (0x4030A4)                                    */
/* ===================================================================== */
int cgibin_verify_seamafile(FILE *a1, const char *a2)
{
  unsigned long long v3; // $s7
  size_t v4;             // $v1
  int v5;                // $v1
  size_t v6;             // $s0
  unsigned int v7;       // $s2
  size_t v8;             // $v0
  size_t v9;             // $s3
  size_t v10;            // $s1
  size_t v11;            // $a2
  size_t v12;            // $v0
  int v13;               // $v0
  int v14;               // $v0
  seama_hdr hdr;         // [sp+18h] (v16 int / v17 u16 / v18 u32)
  char v19[16];          // [sp+24h] BYREF   computed digest
  char v20[16];          // [sp+34h] BYREF   stored checksum
  char v21[88];          // [sp+44h] BYREF   MD5 context
  char v22[1028];        // [sp+9Ch] BYREF   metadata / data buffer
  void *ptr;             // [sp+4A0h]
  void *v24;             // [sp+4A4h]
  void *v25;             // [sp+4A8h]
  void *v26;             // [sp+4ACh]

  rewind(a1);
  ptr = &hdr;
  v24 = v20;
  v3 = 0;
  v25 = v21;
  v26 = v19;
  while ( 1 )
  {
    v14 = feof(a1);
    v5 = 0;
    if ( v14 )
      break;
    if ( ferror(a1) || (v4 = fread(ptr, 1u, 0xCu, a1)) == 0 )
    {
      v5 = 0;
      break;
    }
    if ( v4 != 12 )
    {
LABEL_26:
      v5 = -1;
      break;
    }
    v5 = -1;
    if ( hdr.magic != 1587782679 )
      break;
    v6 = hdr.metalen;
    if ( hdr.metalen >= 0x401u )
      break;
    v7 = hdr.datalen;
    if ( hdr.datalen )
    {
      v8 = fread(v24, 1u, 0x10u, a1);
      v5 = -1;
      if ( v8 != 16 )
        break;
    }
    if ( v6 )
    {
      v9 = fread(v22, 1u, v6, a1);
      if ( v9 != v6 )
        goto LABEL_26;
      if ( a2 )
      {
        v10 = 0;
        do
        {
          if ( !strcasecmp(a2, &v22[v10]) )
          {
            LODWORD(v3) = v3 + (v7 == 0);
            ++HIDWORD(v3);
          }
          v10 += strlen(&v22[v10]) + 1;
        }
        while ( v10 < v9 );
      }
    }
    if ( v7 )
    {
      MD5Init(v25);
      do
      {
        if ( feof(a1) || ferror(a1) )
          break;
        v11 = v7;
        if ( v7 >= 0x401 )
          v11 = 1024;
        v12 = fread(v22, 1u, v11, a1);
        v7 -= v12;
        MD5Update(v25, v22, v12);
      }
      while ( v7 );
      MD5Final(v26, v25);
      v13 = memcmp(v24, v26, 0x10u);
      v5 = -1;
      if ( v13 )
        break;
    }
  }
  if ( a2 && !v3 )
    return -1;
  return v5;
}

/* ===================================================================== */
/* MD5 primitives                                                        */
/* ===================================================================== */
int MD5Init(void *a1v)
{
  unsigned int *a1 = (unsigned int *)a1v;
  int result; // $v0

  a1[3] = 271733878;
  a1[0] = 1732584193;
  a1[1] = (unsigned int)-271733879;
  result = -1732584194;
  a1[2] = (unsigned int)-1732584194;
  a1[5] = 0;
  a1[4] = 0;
  return result;
}

/* MD5 block transform (0x416DBC) */
#define v141 Xblk[0]
#define v142 Xblk[1]
#define v143 Xblk[2]
#define v144 Xblk[3]
#define v145 Xblk[4]
#define v146 Xblk[5]
#define v147 Xblk[6]
#define v148 Xblk[7]
#define v149 Xblk[8]
#define v150 Xblk[9]
#define v151 Xblk[10]
#define v152 Xblk[11]
#define v153 Xblk[12]
#define v154 Xblk[13]
#define v155 Xblk[14]
#define v156 Xblk[15]

int *sub_416DBC(int *a1, unsigned char *a2)
{
  unsigned int v2;  // $t2
  unsigned int v3;  // $t0
  unsigned int v4;  // $a3
  unsigned int v5;  // $t1
  unsigned int *v8; // $v1
  unsigned int v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20;
  unsigned int v21, v22, v23, v24, v25, v26, v27, v28, v29, v30, v31, v32;
  unsigned int v33, v34, v35, v36, v37, v38, v39, v40, v41, v42, v43, v44;
  unsigned int v45, v46, v47, v48, v49, v50, v51, v52, v53, v54, v55, v56;
  unsigned int v57, v58, v59, v60, v61, v62, v63, v64, v65, v66, v67, v68;
  unsigned int v69, v70, v71, v72, v73, v74, v75, v76, v77, v78, v79, v80;
  unsigned int v81, v82, v83, v84, v85, v86, v87, v88, v89, v90, v91, v92;
  unsigned int v93, v94, v95, v96, v97, v98, v99, v100, v101, v102, v103, v104;
  unsigned int v105, v106, v107, v108, v109, v110, v111, v112, v113, v114;
  unsigned int v115, v116, v117, v118, v119, v120, v121, v122, v123, v124;
  unsigned int v125, v126, v127, v128, v129, v130, v131, v132, v133, v134;
  unsigned int v135, v136, v137, v138;
  unsigned int *v139; // $v0
  unsigned int *result;// $v0
  unsigned int Xblk[16];
  unsigned int *v157; // [sp+48h] BYREF
  unsigned int *v158; // [sp+4Ch]

  v2 = (unsigned int)*a1;
  v3 = (unsigned int)a1[1];
  v4 = (unsigned int)a1[2];
  v5 = (unsigned int)a1[3];
  v158 = Xblk;
  v157 = Xblk;
  do
  {
    v8 = v157;
    *v157 = (unsigned int)((a2[1] << 8) | (a2[2] << 16) | *a2 | (a2[3] << 24));
    v157 = v8 + 1;
    a2 += 4;
  }
  while ( v8 + 1 != Xblk + 16 );

  v9 = v141 - 680876936 + v2 + (~v3 & v5 | v4 & v3);
  v10 = ((v9 << 7) | (v9 >> 25)) + v3;
  v11 = v142 - 389564586 + v5 + (~v10 & v4 | v10 & v3);
  v12 = ((v11 << 12) | (v11 >> 20)) + v10;
  v13 = v143 + 606105819 + v4 + (~v12 & v3 | v12 & v10);
  v14 = ((v13 << 17) | (v13 >> 15)) + v12;
  v15 = v144 - 1044525330 + v3 + (~v14 & v10 | v14 & v12);
  v16 = ((v15 << 22) | (v15 >> 10)) + v14;
  v17 = v145 - 176418897 + v10 + (~v16 & v12 | v16 & v14);
  v18 = ((v17 << 7) | (v17 >> 25)) + v16;
  v19 = v146 + 1200080426 + v12 + (~v18 & v14 | v18 & v16);
  v20 = ((v19 << 12) | (v19 >> 20)) + v18;
  v21 = v147 - 1473231341 + v14 + (~v20 & v16 | v20 & v18);
  v22 = ((v21 << 17) | (v21 >> 15)) + v20;
  v23 = v148 - 45705983 + v16 + (~v22 & v18 | v22 & v20);
  v24 = ((v23 << 22) | (v23 >> 10)) + v22;
  v25 = v149 + 1770035416 + v18 + (~v24 & v20 | v24 & v22);
  v26 = ((v25 << 7) | (v25 >> 25)) + v24;
  v27 = v150 - 1958414417 + v20 + (~v26 & v22 | v26 & v24);
  v28 = ((v27 << 12) | (v27 >> 20)) + v26;
  v29 = v151 - 42063 + v22 + (~v28 & v24 | v28 & v26);
  v30 = ((v29 << 17) | (v29 >> 15)) + v28;
  v31 = v152 - 1990404162 + v24 + (~v30 & v26 | v30 & v28);
  v32 = ((v31 << 22) | (v31 >> 10)) + v30;
  v33 = v153 + 1804603682 + v26 + (~v32 & v28 | v32 & v30);
  v34 = ((v33 << 7) | (v33 >> 25)) + v32;
  v35 = v154 - 40341101 + v28 + (~v34 & v30 | v34 & v32);
  v36 = ((v35 << 12) | (v35 >> 20)) + v34;
  v37 = v155 - 1502002290 + v30 + (~v36 & v32 | v36 & v34);
  v38 = ((v37 << 17) | (v37 >> 15)) + v36;
  v39 = v156 + 1236535329 + v32 + (~v38 & v34 | v38 & v36);
  v40 = ((v39 << 22) | (v39 >> 10)) + v38;
  v41 = v142 - 165796510 + v34 + (v40 & v36 | v38 & ~v36);
  v42 = ((32 * v41) | (v41 >> 27)) + v40;
  v43 = v147 - 1069501632 + v36 + (v42 & v38 | v40 & ~v38);
  v44 = ((v43 << 9) | (v43 >> 23)) + v42;
  v45 = v152 + 643717713 + v38 + (v44 & v40 | v42 & ~v40);
  v46 = ((v45 << 14) | (v45 >> 18)) + v44;
  v47 = v141 - 373897302 + v40 + (v46 & v42 | v44 & ~v42);
  v48 = ((v47 << 20) | (v47 >> 12)) + v46;
  v49 = v146 - 701558691 + v42 + (v48 & v44 | v46 & ~v44);
  v50 = ((32 * v49) | (v49 >> 27)) + v48;
  v51 = v151 + 38016083 + v44 + (v50 & v46 | v48 & ~v46);
  v52 = ((v51 << 9) | (v51 >> 23)) + v50;
  v53 = v156 - 660478335 + v46 + (v52 & v48 | v50 & ~v48);
  v54 = ((v53 << 14) | (v53 >> 18)) + v52;
  v55 = v145 - 405537848 + v48 + (v54 & v50 | v52 & ~v50);
  v56 = ((v55 << 20) | (v55 >> 12)) + v54;
  v57 = v150 + 568446438 + v50 + (v56 & v52 | v54 & ~v52);
  v58 = ((32 * v57) | (v57 >> 27)) + v56;
  v59 = v155 - 1019803690 + v52 + (v58 & v54 | v56 & ~v54);
  v60 = ((v59 << 9) | (v59 >> 23)) + v58;
  v61 = v144 - 187363961 + v54 + (v60 & v56 | v58 & ~v56);
  v62 = ((v61 << 14) | (v61 >> 18)) + v60;
  v63 = v149 + 1163531501 + v56 + (v62 & v58 | v60 & ~v58);
  v64 = ((v63 << 20) | (v63 >> 12)) + v62;
  v65 = v154 - 1444681467 + v58 + (v64 & v60 | v62 & ~v60);
  v66 = ((32 * v65) | (v65 >> 27)) + v64;
  v67 = v143 - 51403784 + v60 + (v66 & v62 | v64 & ~v62);
  v68 = ((v67 << 9) | (v67 >> 23)) + v66;
  v69 = v148 + 1735328473 + v62 + (v68 & v64 | v66 & ~v64);
  v70 = ((v69 << 14) | (v69 >> 18)) + v68;
  v71 = v153 - 1926607734 + v64 + (v70 & v66 | v68 & ~v66);
  v72 = ((v71 << 20) | (v71 >> 12)) + v70;
  v73 = v146 - 378558 + v66 + (v70 ^ v68 ^ v72);
  v74 = ((16 * v73) | (v73 >> 28)) + v72;
  v75 = v149 - 2022574463 + v68 + (v72 ^ v70 ^ v74);
  v76 = ((v75 << 11) | (v75 >> 21)) + v74;
  v77 = v152 + 1839030562 + v70 + (v74 ^ v72 ^ v76);
  v78 = ((v77 << 16) | HIWORD(v77)) + v76;
  v79 = v155 - 35309556 + v72 + (v76 ^ v74 ^ v78);
  v80 = ((v79 << 23) | (v79 >> 9)) + v78;
  v81 = v142 - 1530992060 + v74 + (v78 ^ v76 ^ v80);
  v82 = ((16 * v81) | (v81 >> 28)) + v80;
  v83 = v145 + 1272893353 + v76 + (v80 ^ v78 ^ v82);
  v84 = ((v83 << 11) | (v83 >> 21)) + v82;
  v85 = v148 - 155497632 + v78 + (v82 ^ v80 ^ v84);
  v86 = ((v85 << 16) | HIWORD(v85)) + v84;
  v87 = v151 - 1094730640 + v80 + (v84 ^ v82 ^ v86);
  v88 = ((v87 << 23) | (v87 >> 9)) + v86;
  v89 = v154 + 681279174 + v82 + (v86 ^ v84 ^ v88);
  v90 = ((16 * v89) | (v89 >> 28)) + v88;
  v91 = v141 - 358537222 + v84 + (v88 ^ v86 ^ v90);
  v92 = ((v91 << 11) | (v91 >> 21)) + v90;
  v93 = v144 - 722521979 + v86 + (v90 ^ v88 ^ v92);
  v94 = ((v93 << 16) | HIWORD(v93)) + v92;
  v95 = v147 + 76029189 + v88 + (v92 ^ v90 ^ v94);
  v96 = ((v95 << 23) | (v95 >> 9)) + v94;
  v97 = v150 - 640364487 + v90 + (v94 ^ v92 ^ v96);
  v98 = ((16 * v97) | (v97 >> 28)) + v96;
  v99 = v153 - 421815835 + v92 + (v96 ^ v94 ^ v98);
  v100 = ((v99 << 11) | (v99 >> 21)) + v98;
  v101 = v156 + 530742520 + v94 + (v98 ^ v96 ^ v100);
  v102 = ((v101 << 16) | HIWORD(v101)) + v100;
  v103 = v143 - 995338651 + v96 + (v100 ^ v98 ^ v102);
  v104 = ((v103 << 23) | (v103 >> 9)) + v102;
  v105 = v141 - 198630844 + v98 + ((v104 | ~v100) ^ v102);
  v106 = ((v105 << 6) | (v105 >> 26)) + v104;
  v107 = v148 + 1126891415 + v100 + ((v106 | ~v102) ^ v104);
  v108 = ((v107 << 10) | (v107 >> 22)) + v106;
  v109 = v155 - 1416354905 + v102 + ((v108 | ~v104) ^ v106);
  v110 = ((v109 << 15) | (v109 >> 17)) + v108;
  v111 = v146 - 57434055 + v104 + ((v110 | ~v106) ^ v108);
  v112 = ((v111 << 21) | (v111 >> 11)) + v110;
  v113 = v153 + 1700485571 + v106 + ((v112 | ~v108) ^ v110);
  v114 = ((v113 << 6) | (v113 >> 26)) + v112;
  v115 = v144 - 1894986606 + v108 + ((v114 | ~v110) ^ v112);
  v116 = ((v115 << 10) | (v115 >> 22)) + v114;
  v117 = v151 - 1051523 + v110 + ((v116 | ~v112) ^ v114);
  v118 = ((v117 << 15) | (v117 >> 17)) + v116;
  v119 = v142 - 2054922799 + v112 + ((v118 | ~v114) ^ v116);
  v120 = ((v119 << 21) | (v119 >> 11)) + v118;
  v121 = v149 + 1873313359 + v114 + ((v120 | ~v116) ^ v118);
  v122 = ((v121 << 6) | (v121 >> 26)) + v120;
  v123 = v156 - 30611744 + v116 + ((v122 | ~v118) ^ v120);
  v124 = ((v123 << 10) | (v123 >> 22)) + v122;
  v125 = v147 - 1560198380 + v118 + ((v124 | ~v120) ^ v122);
  v126 = ((v125 << 15) | (v125 >> 17)) + v124;
  v127 = v154 + 1309151649 + v120 + ((v126 | ~v122) ^ v124);
  v128 = ((v127 << 21) | (v127 >> 11)) + v126;
  v129 = v145 - 145523070 + v122 + ((v128 | ~v124) ^ v126);
  v130 = ((v129 << 6) | (v129 >> 26)) + v128;
  v131 = v152 - 1120210379 + v124 + ((v130 | ~v126) ^ v128);
  v132 = ((v131 << 10) | (v131 >> 22)) + v130;
  v133 = v143 + 718787259 + v126 + ((v132 | ~v128) ^ v130);
  v134 = ((v133 << 15) | (v133 >> 17)) + v132;
  v135 = v150 - 343485551 + v128 + ((v134 | ~v130) ^ v132);
  v136 = (unsigned int)*a1 + v130;
  v137 = v134 + (unsigned int)a1[1] + ((v135 >> 11) | (v135 << 21));
  v138 = (unsigned int)a1[2] + v134;
  a1[3] = (int)((unsigned int)a1[3] + v132);
  *a1 = (int)v136;
  a1[1] = (int)v137;
  a1[2] = (int)v138;
  v158 = Xblk;
  do
  {
    v139 = v158;
    *(_BYTE *)v158 = 0;
    result = (unsigned int *)((char *)v139 + 1);
    v158 = result;
  }
  while ( result != v157 );
  return (int *)result;
}

#undef v141
#undef v142
#undef v143
#undef v144
#undef v145
#undef v146
#undef v147
#undef v148
#undef v149
#undef v150
#undef v151
#undef v152
#undef v153
#undef v154
#undef v155
#undef v156

bool MD5Update(void *ctx, const void *data, unsigned int a3)
{
  unsigned char *a1 = (unsigned char *)ctx;
  const unsigned char *a2 = (const unsigned char *)data;
  unsigned int v3;    // $v0
  int v7;             // $a1
  unsigned int v8;    // $s1
  unsigned int v9;    // $s0
  _BYTE *v13;         // $v1
  unsigned char *v10; // $a2
  unsigned int v11;   // $a1
  char v12;           // $a0
  unsigned char *v14; // $s1
  unsigned char *v15; // $a1
  unsigned int v16;   // $v1
  unsigned int v17;   // $a3
  _BOOL4 result;      // $v0
  unsigned char *v19; // $t1
  unsigned char *v20; // $t0

  v3 = *(_DWORD *)(a1 + 16);
  v7 = (v3 >> 3) & 0x3F;
  *(_DWORD *)(a1 + 16) = 8 * a3 + v3;
  if ( __CFADD__(8 * a3, v3) )
    ++*(_DWORD *)(a1 + 20);
  v8 = 64 - v7;
  *(_DWORD *)(a1 + 20) += a3 >> 29;
  v9 = 0;
  if ( a3 >= 64 - (unsigned int)v7 )
  {
    v10 = a1 + v7 + 24;
    v11 = 0;
    do
    {
      v12 = *(_BYTE *)(a2 + v11);
      v13 = (_BYTE *)(v10 + v11++);
      *v13 = v12;
    }
    while ( v11 < v8 );
    sub_416DBC((int *)a1, (unsigned char *)(a1 + 24));
    v9 = v8;
    v14 = (unsigned char *)(a2 + v8);
    while ( 1 )
    {
      v15 = v14;
      v14 += 64;
      if ( v9 + 63 >= a3 )
        break;
      v9 += 64;
      sub_416DBC((int *)a1, v15);
    }
    v7 = 0;
  }
  v16 = a3 - v9;
  v17 = 0;
  while ( 1 )
  {
    result = v17 < v16;
    v19 = (unsigned char *)(a2 + v9 + v17);
    v20 = (unsigned char *)(a1 + v7 + 24 + v17);
    if ( v17++ >= v16 )
      break;
    *v20 = *v19;
  }
  return result;
}

_BYTE *MD5Final(void *a1v, void *a2v)
{
  unsigned char *a1 = (unsigned char *)a1v; /* digest out      */
  unsigned char *a2 = (unsigned char *)a2v; /* MD5 context     */
  unsigned int v2;    // $v1
  int v4;             // $a1
  unsigned int v5;    // $t3
  int v7;             // $v0
  unsigned char *v8;  // $a0
  unsigned char *v9;  // $v1
  unsigned int w;     // per-word value
  int v10;            // $a1
  unsigned char *v12; // $a0
  _BYTE *result;      // $v0
  _BYTE v14[12];      // [sp+18h] BYREF

  v2 = *(_DWORD *)(a2 + 16);
  v4 = *(_DWORD *)(a2 + 20);
  v5 = (v2 >> 3) & 0x3F;
  v14[0] = (unsigned char)(v2);
  v14[1] = (unsigned char)(v2 >> 8);
  v14[2] = (unsigned char)(v2 >> 16);
  v14[3] = (unsigned char)(v2 >> 24);
  v14[4] = (unsigned char)(v4);
  v14[5] = (unsigned char)(v4 >> 8);
  v14[6] = (unsigned char)(v4 >> 16);
  v14[7] = (unsigned char)(v4 >> 24);
  v7 = 56;
  if ( v5 >= 0x38 )
    v7 = 120;
  MD5Update(a2, unk_433470, (unsigned int)(v7 - (int)v5));
  MD5Update(a2, v14, 8u);
  v8 = a1;
  v9 = a2;
  v10 = 0;
  do
  {
    w = *(_DWORD *)v9;
    v10 += 4;
    /* Faithful to 417D48-417D80: out[0]=byte0 (sb of lw),
     * out[1]=byte1 (srl 8 + sb), out[2]=byte0 (lhu + sb),
     * out[3]=byte0 (lbu + sb).  Do not "correct" lhu/lbu into shifts. */
    v8[0] = (unsigned char)w;                       /* byte0 */
    v8[1] = (unsigned char)(w >> 8);                /* byte1 */
    v8[2] = (unsigned char)(*(unsigned short *)&w); /* byte0 */
    v8[3] = (unsigned char)(*(unsigned char *)&w);  /* byte0 */
    v9 += 4;
    v8 += 4;
  }
  while ( v10 != 16 );
  v12 = a2;
  result = (_BYTE *)(a2 + 88);
  do
    *v12++ = 0;
  while ( v12 != result );
  return result;
}

/* ===================================================================== */
/* seama_file_check (0x406D8C) : link-only dependency (caller of entry)  */
/* ===================================================================== */
int seama_file_check(char *a1, int a2)
{
  (void)a1;
  (void)a2;
  return -1;
}
