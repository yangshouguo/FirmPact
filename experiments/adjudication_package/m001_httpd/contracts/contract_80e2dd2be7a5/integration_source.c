/*
 * reconstruction.c
 *
 * contract_id : contract_80e2dd2be7a5
 * entry       : file_md5_des (0x4c37c0)
 * sink        : open         (0x5e7090)
 *
 * Reconstructed source-to-sink slice:
 *   file_md5_des -> open(input), read, sub_4C367C -> md5/des -> open(output), write
 *
 * Bodies follow the supplied decompilation, preserving control flow,
 * fallthrough, label blocks, buffer sizes and sink-argument construction.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/syscall.h>

#include "reconstruction.h"

/* ------------------------------------------------------------------ */
/* Data tables (contents not recoverable from the artifacts).          */
/* Declared in this order so the sub_4C0DA4 pointer walk from          */
/* dword_5601D0 reaches the dword_560210 sentinel after 16 words.      */
/* ------------------------------------------------------------------ */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_80e2dd2be7a5/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int dword_55F9D0[512];
int dword_5601D0[16];
int dword_560210[512];

/* Standard MD5 padding: 0x80 followed by zeros. */
char byte_59E5E0[64] = { (char)0x80 };

/* DES key/parameter bytes (values absent from the artifacts). */
unsigned char byte_59E620[16];

/* __CFADD__ replacement: unsigned carry out of a + b. */
static int recon_carry_add(unsigned int a, unsigned int b)
{
  return (a + b) < a;
}

/* ------------------------------------------------------------------ */
/* Sink: open (0x5e7090) -- libc import (.extern open).                */
/* Reimplemented through the kernel openat syscall so the slice links  */
/* and does not depend on <fcntl.h> (which would redeclare open).      */
/* The firmware calls open() with only two arguments (flags 0x302      */
/* carries O_CREAT), so the optional mode is recovered exactly as the  */
/* ABI would: from the variadic argument list.                         */
/* ------------------------------------------------------------------ */
#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

int sink_hook_open(const char *path, int flags, ...)
{
  mode_t mode = 0;

  if (flags & 0x40) /* O_CREAT */
  {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, int);
    va_end(ap);
  }
#ifdef SYS_openat
  return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
#else
  return (int)syscall(SYS_open, path, flags, mode);
#endif
}

/* ------------------------------------------------------------------ */
/* Entry: file_md5_des (0x4c37c0)                                       */
/* ------------------------------------------------------------------ */
int file_md5_des(const char *a1, const char *a2, int a3)
{
  int v4;             /* $v0 */
  int v6;             /* $s2 */
  const char *v7;     /* $a0 */
  int v8;             /* $a1 */
  int v10;            /* $v0 */
  int v11;            /* $s1 */
  int v12;            /* $s0 */
  _BYTE v13[16384];   /* [sp+20h] [-10000h] BYREF */
  char v14[49152];    /* [sp+4020h] [-C000h] BYREF */

  v4 = sink_hook_open(a1, 0);
  v6 = v4;
  if ( v4 < 0 )
  {
    v7 = "open input file";
    goto LABEL_5;
  }
  v8 = (int)read(v4, v13, 0x3FFF);
  if ( v8 < 0 )
  {
    v7 = "read";
    goto LABEL_5;
  }
  if ( v8 == 0x3FFF )
  {
    printf("file too large!\n ");
    return -1;
  }
  v11 = sub_4C367C(v13, v8, v14, 49152, byte_59E620, a3);
  v10 = sink_hook_open(a2, 770);
  v12 = v10;
  if ( v10 < 0 )
  {
    v7 = "open output file";
    goto LABEL_5;
  }
  if ( write(v10, v14, v11) < 0 )
    perror("write");
  close(v6);
  close(v12);
  return 0;
LABEL_5:
  perror(v7);
  return -1;
}

/* ------------------------------------------------------------------ */
/* sub_4C367C (0x4c367c) -- "file too small / md5+des envelope"         */
/* Callsite of sub_4C367C in file_md5_des carries the full 6 arguments  */
/* (v13, v8, v14, 49152, byte_59E620, a3); no argument is unresolved.   */
/* ------------------------------------------------------------------ */
int sub_4C367C(unsigned char *a1, int a2, char *a3, int a4, unsigned char *a5, int a6)
{
  int result;              /* $v0 */
  int v11;                 /* dc */
  int v12;                 /* $a1 */
  unsigned char *v13;      /* $s0 */
  unsigned char v14[28];   /* [sp+20h] [-1Ch] BYREF */

  if ( a6 )
  {
    if ( a2 < a4 - 23 )
    {
      md5_make_digest(v14, (char *)a1, (unsigned int)a2);
      memcpy(a3, v14, 16);
      return (int)(uintptr_t)(des_min_do(a1, a2, (unsigned char *)(a3 + 16),
                              a4 - 16, a5, 1) + 16);
    }
    goto LABEL_5;
  }
  v11 = (a4 + 8 >= a2);
  v12 = a2 - 16;
  if ( !v11 )
  {
LABEL_5:
    puts("output buf too small.\r");
    return -1;
  }
  v13 = des_min_do(a1 + 16, v12, (unsigned char *)a3, a4, a5, 0);
  result = md5_verify_digest(a1, a3, (unsigned int)(uintptr_t)v13);
  if ( result >= 0 )
    return (int)(uintptr_t)v13;
  return result;
}

/* ------------------------------------------------------------------ */
/* md5_make_digest (0x4c32ac)                                           */
/* ------------------------------------------------------------------ */
int md5_make_digest(unsigned char *a1, char *a2, unsigned int a3)
{
  _DWORD v7[27];   /* [sp+18h] [-6Ch] BYREF */

  MD5_Init(v7);
  MD5_Update(v7, a2, a3);
  return MD5_Final(a1, v7);
}

/* ------------------------------------------------------------------ */
/* md5_verify_digest (0x4c3618)                                         */
/* ------------------------------------------------------------------ */
BOOL md5_verify_digest(unsigned char *a1, char *a2, unsigned int a3)
{
  _BYTE v5[20];   /* [sp+18h] [-14h] BYREF */

  md5_make_digest(v5, a2, a3);
  return memcmp(v5, a1, 16) == 0;
}

/* ------------------------------------------------------------------ */
/* MD5_Init (0x4c2220)                                                  */
/* ------------------------------------------------------------------ */
int MD5_Init(_DWORD *a1)
{
  int result;   /* $v0 */

  a1[5] = 271733878;
  a1[2] = 1732584193;
  a1[3] = -271733879;
  result = -1732584194;
  a1[4] = -1732584194;
  a1[1] = 0;
  *a1 = 0;
  return result;
}

/* ------------------------------------------------------------------ */
/* MD5_Update (0x4c2f90) -- link-only in the contract, body reconstructed */
/* ------------------------------------------------------------------ */
char *MD5_Update(_DWORD *a1, char *a2, unsigned int a3)
{
  unsigned int v3;         /* $a3 */
  unsigned int v4;         /* $s1 */
  int v5;                  /* $a2 */
  int v8;                  /* $v1 */
  int v9;                  /* $a0 */
  unsigned char *v10;      /* $a2 */
  int *v11;                /* $a3 */
  char *result;            /* $v0 */
  int v13[16];             /* [sp+18h] [-40h] BYREF */
  int *vend;               /* &vars0, right after v13[16] */

  vend = v13 + 16;
  v3 = *a1;
  v4 = a3;
  v5 = 8 * (int)a3;
  if ( recon_carry_add((unsigned int)v5, *a1) )
    ++a1[1];
  v8 = (int)a1[1] + (int)(v4 >> 29);
  *a1 += (unsigned int)v5;
  a1[1] = (unsigned int)v8;
  v9 = (int)((v3 >> 3) & 0x3F);
  while ( 1 )
  {
    result = (char *)a1 + v9;
    if ( !v4 )
      break;
    ++v9;
    result[24] = *a2;
    if ( v9 == 64 )
    {
      v10 = (unsigned char *)a1;
      v11 = v13;
      do
      {
        *v11++ = (v10[27] << 24) | (v10[26] << 16) | v10[24] | (v10[25] << 8);
        v10 += 4;
      }
      while ( v11 != vend );
      sub_4C225C(a1 + 2, v13);
      v9 = 0;
    }
    ++a2;
    --v4;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* MD5_Final (0x4c30bc)                                                 */
/* ------------------------------------------------------------------ */
int MD5_Final(unsigned char *a1, _DWORD *a2)
{
  unsigned int v2;         /* $v1 */
  int v5;                  /* $v0 */
  _DWORD *v6;              /* $s0 */
  int *v7;                 /* $a3 */
  unsigned char *v8;       /* $a2 */
  int v9;                  /* $a2 */
  int v10;                 /* $v0 */
  int v12[16];             /* [sp+18h] [-40h] BYREF, followed by v13[2] */
  int *v13;                /* [sp+50h] [-8h] BYREF : aliases v12 + 14 */

  v13 = v12 + 14;
  v2 = *a2;
  v13[1] = (int)a2[1];
  v13[0] = (int)v2;
  if ( ((v2 >> 3) & 0x3F) >= 0x38 )
    v5 = 120;
  else
    v5 = 56;
  MD5_Update(a2, byte_59E5E0, v5 - (int)((v2 >> 3) & 0x3F));
  v6 = a2;
  v7 = v12;
  v8 = (unsigned char *)a2;
  do
  {
    *v7++ = (v8[27] << 24) | (v8[26] << 16) | v8[24] | (v8[25] << 8);
    v8 += 4;
  }
  while ( v7 != v13 );
  sub_4C225C(a2 + 2, v12);
  v9 = 0;
  do
  {
    v10 = (int)v6[2];
    v9 += 4;
    *((_BYTE *)v6 + 89) = BYTE2(v10);
    *((_BYTE *)v6 + 90) = BYTE1(v10);
    *((_BYTE *)v6 + 91) = HIBYTE(v10);
    *((_BYTE *)v6++ + 88) = (unsigned char)v10;
  }
  while ( v9 != 16 );
  return (int)(uintptr_t)memcpy(a1, a2 + 22, 16);
}

/* ------------------------------------------------------------------ */
/* sub_4C225C (0x4c225c) -- MD5 compression function.                  */
/* MD5_Init uses the standard MD5 IV constants and MD5_Update decodes   */
/* the 64-byte block little-endian, so this is the standard MD5         */
/* transform over a 4-word state and a 16-word block.                   */
/* ------------------------------------------------------------------ */
static const unsigned int md5_K[64] = {
  0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
  0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
  0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
  0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
  0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
  0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
  0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
  0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
  0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
  0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
  0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
  0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
  0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
  0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
  0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
  0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
};
static const int md5_S[64] = {
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

void sub_4C225C(_DWORD *state, int *block)
{
  unsigned int a = state[0], b = state[1], c = state[2], d = state[3];
  unsigned int x[16];
  int i;

  for ( i = 0; i < 16; ++i )
    x[i] = (unsigned int)block[i];

  for ( i = 0; i < 64; ++i )
  {
    unsigned int f;
    int g;

    if ( i < 16 )
    {
      f = (b & c) | (~b & d);
      g = i;
    }
    else if ( i < 32 )
    {
      f = (d & b) | (~d & c);
      g = (5 * i + 1) & 15;
    }
    else if ( i < 48 )
    {
      f = b ^ c ^ d;
      g = (3 * i + 5) & 15;
    }
    else
    {
      f = c ^ (b | ~d);
      g = (7 * i) & 15;
    }
    f = f + a + md5_K[i] + x[g];
    a = d;
    d = c;
    c = b;
    b = b + ((f << md5_S[i]) | (f >> (32 - md5_S[i])));
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
}

/* ------------------------------------------------------------------ */
/* sub_4C0DA4 (0x4c0da4) -- DES key-schedule / table mixing            */
/* ------------------------------------------------------------------ */
int sub_4C0DA4(unsigned char *a1, int *a2)
{
  unsigned int v2;      /* $v1 */
  int v3;               /* $a3 */
  int v4;               /* $a0 */
  unsigned int v5;      /* $a2 */
  unsigned int v6;      /* $a0 */
  int v7;               /* $v1 */
  unsigned int v8;      /* $a0 */
  int v9;               /* $v1 */
  int v10;              /* $a2 */
  unsigned int v11;     /* $v1 */
  int v12;              /* $a2 */
  int v13;              /* $v0 */
  int v14;              /* $a2 */
  unsigned int v15;     /* $t6 */
  int *v16;             /* $t9 */
  unsigned int v18;     /* $t5 */
  unsigned int v19;     /* $a0 */
  unsigned int v20;     /* $a1 */
  unsigned int v21;     /* $v0 */
  unsigned int v22;     /* $v1 */
  int v23;              /* $t4 */
  int v24;              /* $t2 */
  int v25;              /* $a3 */
  int v26;              /* $a0 */
  unsigned int v27;     /* $v0 */
  unsigned int v28;     /* $v1 */
  int result;           /* $v0 */

  v2 = (a1[5] << 8) | a1[4] | (a1[6] << 16) | (a1[7] << 24);
  v3 = (a1[1] << 8) | *a1 | (a1[2] << 16) | (a1[3] << 24);
  v4 = ((v2 >> 4) ^ v3) & 0xF0F0F0F;
  v5 = (((((16 * v4) ^ v2) << 18)
      ^ (16 * v4)
      ^ v2)
     & 0xCCCC0000)
     ^ (16 * v4)
     ^ v2
     ^ ((((((16 * v4) ^ v2) << 18) ^ (16 * v4) ^ v2) & 0xCCCC0000) >> 18);
  v6 = ((((v4 ^ v3) << 18) ^ v4 ^ v3) & 0xCCCC0000) ^ v4 ^ v3
     ^ (((((v4 ^ v3) << 18) ^ v4 ^ v3) & 0xCCCC0000) >> 18);
  v7 = ((v5 >> 1) ^ v6) & 0x55555555;
  v8 = v7 ^ v6;
  v9 = (2 * v7) ^ v5;
  v10 = ((v8 >> 8) ^ v9) & 0xFF00FF;
  v11 = v10 ^ v9;
  v12 = (v10 << 8) ^ v8;
  v13 = ((v11 >> 1) ^ v12) & 0x55555555;
  v14 = v13 ^ v12;
  v15 = ((v14 & 0xF0000000) >> 4)
      | (((2 * v13) ^ v11) & 0xFF00)
      | ((unsigned char)((2 * v13) ^ v11) << 16)
      | ((((2 * v13) ^ v11) & 0xFF0000) >> 16);
  v16 = dword_5601D0;
  v18 = v14 & 0xFFFFFFF;
  while ( 1 )
  {
    v19 = v18 << 26;
    if ( *v16 )
    {
      v20 = v15 << 26;
      v21 = v18 >> 2;
      v22 = v15 >> 2;
    }
    else
    {
      v19 = v18 << 27;
      v20 = v15 << 27;
      v21 = v18 >> 1;
      v22 = v15 >> 1;
    }
    v18 = (v19 | v21) & 0xFFFFFFF;
    v15 = (v20 | v22) & 0xFFFFFFF;
    v23 = (v18 >> 20) & 1;
    v24 = dword_55F9D0[(((v18 >> 14) & 0x30) | ((v18 >> 13) & 0xF)) + 128];
    v25 = dword_55F9D0[(v19 | v21) & 0x3F];
    v26 = dword_55F9D0[((v15 >> 15) & 0x3F) + 384]
        | dword_55F9D0[(((unsigned char)v20 | (unsigned char)v22) & 0x3F) + 256]
        | dword_55F9D0[(((v15 >> 8) & 0x3C) | ((v15 >> 7) & 3)) + 320]
        | dword_55F9D0[(((v15 >> 22) & 0x30) | ((v15 >> 21) & 0xF)) + 448];
    v27 = (unsigned short)(HIWORD(dword_55F9D0[(((v18 >> 7) & 0x3C) | ((unsigned char)v18 >> 6)) + 64])
                           | v24
                           | v25
                           | HIWORD(dword_55F9D0[(((v18 >> 21) & 6) | v23 | ((v18 >> 22) & 0x38)) + 192]))
        | (v26 << 16);
    v28 = ((dword_55F9D0[(((v18 >> 7) & 0x3C) | ((unsigned char)v18 >> 6)) + 64]
          | v24
          | v25
          | (unsigned int)dword_55F9D0[(((v18 >> 21) & 6) | v23 | ((v18 >> 22) & 0x38)) + 192]) >> 16)
        | (v26 & 0xFFFF0000);
    result = (v27 >> 30) | (4 * v27);
    ++v16;
    *a2 = result;
    a2[1] = (v28 >> 26) | (v28 << 6);
    if ( v16 == dword_560210 )
      break;
    a2 += 2;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* sub_4BF250 (0x4bf250) -- DES FEISTEL / SP-box mix                    */
/* ------------------------------------------------------------------ */
int sub_4BF250(int *a1, _DWORD *a2, int a3)
{
  unsigned int v3;      /* $a3 */
  int v5;               /* $a0 */
  int v6;               /* $v1 */
  int v7;               /* $a0 */
  int v8;               /* $v1 */
  int v9;               /* $a3 */
  unsigned int v10;     /* $v1 */
  int v11;              /* $a3 */
  int v12;              /* $t0 */
  unsigned int v13;     /* $a3 */
  int v14;              /* $t0 */
  int v15;              /* $a0 */
  unsigned int v16;     /* $t0 */
  int v17;              /* $a0 */
  int v18;              /* $v1 */
  unsigned int v19;     /* $t4 */
  unsigned int v20;     /* $t6 */
  _DWORD *v21;          /* $t7 */
  int i;                /* $t8 */
  unsigned int v23;     /* $a0 */
  unsigned int v24;     /* $v1 */
  int v25;              /* $t1 */
  unsigned int v26;     /* $t3 */
  unsigned int v27;     /* $v1 */
  int v28;              /* $t2 */
  unsigned int v29;     /* $a0 */
  unsigned int v30;     /* $v1 */
  unsigned int v31;     /* $a0 */
  unsigned int v32;     /* $v1 */
  unsigned int v33;     /* $v0 */
  _DWORD *v34;          /* $t7 */
  int j;                /* $t8 */
  unsigned int v36;     /* $a0 */
  unsigned int v37;     /* $v1 */
  int v38;              /* $t1 */
  unsigned int v39;     /* $t3 */
  unsigned int v40;     /* $v1 */
  int v41;              /* $t2 */
  unsigned int v42;     /* $a0 */
  unsigned int v43;     /* $v1 */
  unsigned int v44;     /* $a0 */
  unsigned int v45;     /* $v1 */
  unsigned int v46;     /* $v1 */
  int v47;              /* $a1 */
  int v48;              /* $a0 */
  unsigned int v49;     /* $a1 */
  int v50;              /* $a0 */
  int v51;              /* $v1 */
  unsigned int v52;     /* $a0 */
  int v53;              /* $v1 */
  int v54;              /* $a1 */
  int v55;              /* $v1 */
  int v56;              /* $a1 */
  int v57;              /* $a0 */
  unsigned int v58;     /* $a1 */
  int v59;              /* $a0 */
  int v60;              /* $v1 */
  int result;           /* $v0 */

  v3 = a1[1];
  v5 = *a1;
  v6 = ((v3 >> 4) ^ v5) & 0xF0F0F0F;
  v7 = v6 ^ v5;
  v8 = (16 * v6) ^ v3;
  v9 = (unsigned short)(HIWORD(v7) ^ v8);
  v10 = v9 ^ v8;
  v11 = (v9 << 16) ^ v7;
  v12 = ((v10 >> 2) ^ v11) & 0x33333333;
  v13 = v12 ^ v11;
  v14 = (4 * v12) ^ v10;
  v15 = ((v13 >> 8) ^ v14) & 0xFF00FF;
  v16 = v15 ^ v14;
  v17 = (v15 << 8) ^ v13;
  v18 = ((v16 >> 1) ^ v17) & 0x55555555;
  v19 = (8 * (v18 ^ v17)) | ((v18 ^ (unsigned int)v17) >> 29);
  v20 = (8 * ((2 * v18) ^ v16)) | (((2 * v18) ^ v16) >> 29);
  if ( a3 )
  {
    v21 = a2;
    for ( i = 0; i != 32; i += 8 )
    {
      v23 = v19 ^ *v21;
      v24 = ((v19 ^ v21[1]) << 28) | ((v19 ^ v21[1]) >> 4);
      v25 = v20
          ^ dword_560210[(v23 >> 26) + 384]
          ^ *(int *)((char *)dword_560210 + (v23 & 0xFC))
          ^ dword_560210[((unsigned short)v23 >> 10) + 128]
          ^ dword_560210[((v23 >> 18) & 0x3F) + 256]
          ^ dword_560210[(v24 >> 26) + 448]
          ^ dword_560210[((unsigned char)((v19 ^ v21[1]) >> 4) >> 2) + 64]
          ^ dword_560210[((unsigned short)((v19 ^ v21[1]) >> 4) >> 10) + 192]
          ^ dword_560210[((v24 >> 18) & 0x3F) + 320];
      v26 = v25 ^ v21[2];
      v27 = ((v25 ^ v21[3]) << 28) | (((unsigned int)v25 ^ v21[3]) >> 4);
      v28 = v19
          ^ dword_560210[(v26 >> 26) + 384]
          ^ *(int *)((char *)dword_560210 + (v26 & 0xFC))
          ^ dword_560210[((unsigned short)v26 >> 10) + 128]
          ^ dword_560210[((v26 >> 18) & 0x3F) + 256]
          ^ dword_560210[(v27 >> 26) + 448]
          ^ dword_560210[((unsigned char)(((unsigned int)v25 ^ v21[3]) >> 4) >> 2) + 64]
          ^ dword_560210[((unsigned short)(((unsigned int)v25 ^ v21[3]) >> 4) >> 10) + 192]
          ^ dword_560210[((v27 >> 18) & 0x3F) + 320];
      v29 = v28 ^ v21[4];
      v30 = ((v28 ^ v21[5]) << 28) | (((unsigned int)v28 ^ v21[5]) >> 4);
      v20 = v25
          ^ dword_560210[(v29 >> 26) + 384]
          ^ *(int *)((char *)dword_560210 + (v29 & 0xFC))
          ^ dword_560210[((unsigned short)v29 >> 10) + 128]
          ^ dword_560210[((v29 >> 18) & 0x3F) + 256]
          ^ dword_560210[(v30 >> 26) + 448]
          ^ dword_560210[((unsigned char)(((unsigned int)v28 ^ v21[5]) >> 4) >> 2) + 64]
          ^ dword_560210[((unsigned short)(((unsigned int)v28 ^ v21[5]) >> 4) >> 10) + 192]
          ^ dword_560210[((v30 >> 18) & 0x3F) + 320];
      v31 = v20 ^ v21[6];
      v32 = ((v20 ^ v21[7]) << 28) | ((v20 ^ v21[7]) >> 4);
      v19 = v28
          ^ dword_560210[(v31 >> 26) + 384]
          ^ *(int *)((char *)dword_560210 + (v31 & 0xFC))
          ^ dword_560210[((unsigned short)v31 >> 10) + 128]
          ^ dword_560210[((v31 >> 18) & 0x3F) + 256]
          ^ dword_560210[(v32 >> 26) + 448]
          ^ dword_560210[((unsigned char)((v20 ^ v21[7]) >> 4) >> 2) + 64]
          ^ dword_560210[((unsigned short)((v20 ^ v21[7]) >> 4) >> 10) + 192]
          ^ dword_560210[((v32 >> 18) & 0x3F) + 320];
      v21 += 8;
    }
    v33 = v19 >> 3;
  }
  else
  {
    v34 = a2;
    for ( j = 0; j != -32; j -= 8 )
    {
      v36 = v19 ^ v34[30];
      v37 = ((v19 ^ v34[31]) << 28) | ((v19 ^ v34[31]) >> 4);
      v38 = v20
          ^ dword_560210[(v36 >> 26) + 384]
          ^ *(int *)((char *)dword_560210 + (v36 & 0xFC))
          ^ dword_560210[((unsigned short)v36 >> 10) + 128]
          ^ dword_560210[((v36 >> 18) & 0x3F) + 256]
          ^ dword_560210[(v37 >> 26) + 448]
          ^ dword_560210[((unsigned char)((v19 ^ v34[31]) >> 4) >> 2) + 64]
          ^ dword_560210[((unsigned short)((v19 ^ v34[31]) >> 4) >> 10) + 192]
          ^ dword_560210[((v37 >> 18) & 0x3F) + 320];
      v39 = v38 ^ v34[28];
      v40 = ((v38 ^ a2[j + 29]) << 28) | (((unsigned int)v38 ^ a2[j + 29]) >> 4);
      v41 = v19
          ^ dword_560210[(v39 >> 26) + 384]
          ^ *(int *)((char *)dword_560210 + (v39 & 0xFC))
          ^ dword_560210[((unsigned short)v39 >> 10) + 128]
          ^ dword_560210[((v39 >> 18) & 0x3F) + 256]
          ^ dword_560210[(v40 >> 26) + 448]
          ^ dword_560210[((unsigned char)(((unsigned int)v38 ^ a2[j + 29]) >> 4) >> 2) + 64]
          ^ dword_560210[((unsigned short)(((unsigned int)v38 ^ a2[j + 29]) >> 4) >> 10) + 192]
          ^ dword_560210[((v40 >> 18) & 0x3F) + 320];
      v42 = v41 ^ v34[26];
      v43 = ((v41 ^ v34[27]) << 28) | (((unsigned int)v41 ^ v34[27]) >> 4);
      v20 = v38
          ^ dword_560210[(v42 >> 26) + 384]
          ^ *(int *)((char *)dword_560210 + (v42 & 0xFC))
          ^ dword_560210[((unsigned short)v42 >> 10) + 128]
          ^ dword_560210[((v42 >> 18) & 0x3F) + 256]
          ^ dword_560210[(v43 >> 26) + 448]
          ^ dword_560210[((unsigned char)(((unsigned int)v41 ^ v34[27]) >> 4) >> 2) + 64]
          ^ dword_560210[((unsigned short)(((unsigned int)v41 ^ v34[27]) >> 4) >> 10) + 192]
          ^ dword_560210[((v43 >> 18) & 0x3F) + 320];
      v44 = v20 ^ v34[24];
      v45 = ((v20 ^ v34[25]) << 28) | ((v20 ^ v34[25]) >> 4);
      v19 = v41
          ^ dword_560210[(v44 >> 26) + 384]
          ^ *(int *)((char *)dword_560210 + (v44 & 0xFC))
          ^ dword_560210[((unsigned short)v44 >> 10) + 128]
          ^ dword_560210[((v44 >> 18) & 0x3F) + 256]
          ^ dword_560210[(v45 >> 26) + 448]
          ^ dword_560210[((unsigned char)((v20 ^ v34[25]) >> 4) >> 2) + 64]
          ^ dword_560210[((unsigned short)((v20 ^ v34[25]) >> 4) >> 10) + 192]
          ^ dword_560210[((v45 >> 18) & 0x3F) + 320];
      v34 -= 8;
    }
    v33 = v19 >> 3;
  }
  v46 = (v19 << 29) | v33;
  v47 = (v20 << 29) | (v20 >> 3);
  v48 = ((v46 >> 1) ^ v47) & 0x55555555;
  v49 = v48 ^ v47;
  v50 = (2 * v48) ^ v46;
  v51 = ((v49 >> 8) ^ v50) & 0xFF00FF;
  v52 = v51 ^ v50;
  v53 = (v51 << 8) ^ v49;
  v54 = ((v52 >> 2) ^ v53) & 0x33333333;
  v55 = v54 ^ v53;
  v56 = (4 * v54) ^ v52;
  v57 = (unsigned short)(HIWORD(v55) ^ v56);
  v58 = v57 ^ v56;
  v59 = (v57 << 16) ^ v55;
  v60 = ((v58 >> 4) ^ v59) & 0xF0F0F0F;
  result = (16 * v60) ^ v58;
  a1[1] = result;
  *a1 = v60 ^ v59;
  return result;
}

/* ------------------------------------------------------------------ */
/* des_min_do (0x4c1a18)                                                */
/* ------------------------------------------------------------------ */
unsigned char *des_min_do(unsigned char *a1, int a2, unsigned char *a3, int a4,
                          unsigned char *a5, int a6)
{
  unsigned char *v6;      /* $s0 */
  int v7;                 /* $s2 */
  unsigned char *result;  /* $v0 */
  unsigned char *v10;     /* $s1 */
  unsigned char *i;       /* $s1 */
  int v12;                /* $v0 */
  int v13;                /* $v1 */
  int v14;                /* $a0 */
  int v15;                /* $a0 */
  int v16;                /* $a0 */
  int v17;                /* $v1 */
  int v18;                /* $v1 */
  int v19;                /* $v1 */
  unsigned char v20;      /* $v0 */
  unsigned char v21;      /* $v1 */
  unsigned int v22;       /* $t0 */
  unsigned int v23;       /* $t1 */
  unsigned int v24;       /* $a1 */
  unsigned int v25;       /* $a2 */
  unsigned int v26;       /* $a3 */
  int v27;                /* $v1 */
  unsigned int v28;       /* $t1 */
  unsigned int v29;       /* $t0 */
  unsigned int v30;       /* [sp+18h] [-88h] BYREF */
  unsigned int v31;       /* [sp+1Ch] [-84h] */
  int v32[32];            /* [sp+20h] [-80h] BYREF */

  v6 = a1;
  v7 = a2;
  if ( !a1 )
    return 0;
  result = 0;
  if ( !a3 )
    return result;
  if ( !a5 )
    return 0;
  result = 0;
  if ( a2 < a4 - 7 )
  {
    sub_4C0DA4(a5, v32);
    if ( a6 )
    {
      for ( i = a3; ; i += 8 )
      {
        result = (unsigned char *)(i - a3);
        if ( v7 <= 0 )
          break;
        if ( v7 < 8 )
        {
          v6 += v7;
          switch ( v7 )
          {
            case 1:
              v14 = 0;
              v13 = 0;
              goto LABEL_26;
            case 2:
              v15 = 0;
              v13 = 0;
              goto LABEL_25;
            case 3:
              v16 = 0;
              v13 = 0;
              goto LABEL_24;
            case 4:
              v13 = 0;
              goto LABEL_23;
            case 5:
              v17 = 0;
              goto LABEL_22;
            case 6:
              v18 = 0;
              goto LABEL_21;
            case 7:
              v19 = 0;
              goto LABEL_20;
            case 8:
              v19 = *--v6 << 24;
LABEL_20:
              v18 = (*--v6 << 16) | v19;
LABEL_21:
              v17 = (*--v6 << 8) | v18;
LABEL_22:
              v13 = *--v6 | v17;
LABEL_23:
              v16 = *--v6 << 24;
LABEL_24:
              v15 = (*--v6 << 16) | v16;
LABEL_25:
              v14 = (*--v6 << 8) | v15;
LABEL_26:
              v12 = *--v6 | v14;
              break;
            default:
              v12 = 0;
              v13 = 0;
              break;
          }
        }
        else
        {
          v12 = (v6[1] << 8) | *v6 | (v6[2] << 16) | (v6[3] << 24);
          v13 = (v6[5] << 8) | v6[4] | (v6[6] << 16) | (v6[7] << 24);
          v6 += 8;
        }
        v30 = (unsigned int)v12;
        v31 = (unsigned int)v13;
        sub_4BF250((int *)&v30, (_DWORD *)v32, 1);
        v20 = (unsigned char)v30;
        v21 = (unsigned char)v31;
        v22 = HIBYTE(v30);
        v23 = HIBYTE(v31);
        v24 = HIWORD(v30);
        v25 = v31 >> 8;
        v26 = HIWORD(v31);
        i[1] = BYTE2(v30);
        i[2] = (unsigned char)v24;
        i[3] = (unsigned char)v22;
        i[5] = (unsigned char)v25;
        i[6] = (unsigned char)v26;
        i[7] = (unsigned char)v23;
        *i = v20;
        i[4] = v21;
        v7 -= 8;
      }
    }
    else
    {
      v10 = a3;
      while ( 1 )
      {
        result = (unsigned char *)(v10 - a3);
        if ( v7 <= 0 )
          break;
        v27 = (v6[1] << 8) | (v6[2] << 16) | *v6 | (v6[3] << 24);
        v31 = (v6[5] << 8) | (v6[6] << 16) | v6[4] | (v6[7] << 24);
        v30 = (unsigned int)v27;
        sub_4BF250((int *)&v30, (_DWORD *)v32, 0);
        v28 = v30;
        v29 = v31;
        if ( v7 < 8 )
        {
          v10 += v7;
          switch ( v7 )
          {
            case 1:
              goto LABEL_40;
            case 2:
              goto LABEL_39;
            case 3:
              goto LABEL_38;
            case 4:
              goto LABEL_37;
            case 5:
              goto LABEL_36;
            case 6:
              goto LABEL_35;
            case 7:
              goto LABEL_34;
            case 8:
              *--v10 = HIBYTE(v31);
LABEL_34:
              *--v10 = BYTE1(v29);
LABEL_35:
              *--v10 = BYTE2(v29);
LABEL_36:
              *--v10 = (unsigned char)v29;
LABEL_37:
              *--v10 = HIBYTE(v28);
LABEL_38:
              *--v10 = BYTE1(v28);
LABEL_39:
              *--v10 = BYTE2(v28);
LABEL_40:
              *--v10 = (unsigned char)v28;
              break;
            default:
              break;
          }
        }
        else
        {
          v10[1] = BYTE2(v30);
          v10[2] = BYTE1(v28);
          v10[3] = HIBYTE(v28);
          v10[5] = BYTE2(v29);
          v10[6] = BYTE1(v29);
          v10[7] = HIBYTE(v29);
          *v10 = (unsigned char)v28;
          v10[4] = (unsigned char)v29;
          v10 += 8;
        }
        v6 += 8;
        v7 -= 8;
      }
    }
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* getModelParameters (0x4e956c) -- link-only closure.                  */
/*                                                                      */
/* Its full body walks an OEM language/parser descriptor table          */
/* (aLanguage .. off_5B068C, stride 19 pointers) plus several config    */
/* globals (dword_5BC630, dword_5A42EC, dword_5A42F0) that are not      */
/* recoverable from the supplied artifacts. None of that state lies on  */
/* the file_md5_des -> open path, so a linkable body is provided that   */
/* reports the "config unavailable" condition without faking success.   */
/* ------------------------------------------------------------------ */
int getModelParameters(void)
{
  return -1;
}
