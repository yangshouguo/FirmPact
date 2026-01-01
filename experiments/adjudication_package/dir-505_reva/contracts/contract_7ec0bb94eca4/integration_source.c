/*
 * hnap_auth_check  @ 0x41527c  (entry function)
 * Reconstructed from IDA decompile (41527C.c).
 * callers: 0x415448
 * callees: 0x4147d0 (b64_decode), 0x4426c8 (strcpy), 0x442730, 0x442750,
 *          0x4427c8, 0x44280c, 0x44283c, 0x442868, 0x4428e8, 0x4428f8
 *
 * Source-to-sink: the "Authorization: Basic <b64>" header value (a1) is
 * base64-decoded into a 500-byte scratch buffer, split at ':' and the
 * decoded username is copied with strcpy() into a 100-byte stack buffer.
 * The strcpy() destination (s[100]) and source (strtok result over the
 * attacker-influenced decoded buffer) are preserved exactly.
 */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

typedef unsigned char _BYTE;

/* decode table + helper defined in b64_decode.c */
extern int unk_42ECD0[256];
int b64_decode(unsigned char *a1, unsigned char *a2, int a3);

bool hnap_auth_check(char *a1)
{
  bool result;       // $v0
  char *v3;          // $v0
  char *v4;          // $s3
  char *v5;          // $v0
  const char *v6;    // $s0
  FILE *v7;          // $v0
  FILE *v8;          // $s1
  char *v9;          // $v0
  char s[100];       // [sp+18h] [-35Ch] BYREF
  char v11[256];     // [sp+7Ch] [-2F8h] BYREF
  char v12[504];     // [sp+17Ch] [-1F8h] BYREF

  if ( !a1 || strncmp(a1, "Basic ", 6u) )
    return 0;
  memset(v12, 0, 0x1F4u);
  v12[b64_decode((unsigned char *)(a1 + 6), (unsigned char *)v12, 500)] = 0;
  v3 = strchr(v12, 58);
  *v3 = 0;
  v4 = v3;
  result = 0;
  if ( v12[0] )
  {
    memset(s, 0, sizeof(s));
    v5 = strtok(v12, ":");
    v6 = 0;
    strcpy(s, v5);
    memset(v11, 0, sizeof(v11));
    v7 = (FILE *)fopen64("/etc/lighttpd/lighttpd.user", "r");
    v8 = v7;
    if ( v7 )
    {
      v6 = 0;
      if ( fgets(v11, 256, v7) )
      {
        v9 = strchr(v11, 58);
        v6 = v9 + 1;
        *v9 = 0;
      }
      fclose(v8);
    }
    return strcmp(v6, v4 + 1) == 0;
  }
  return result;
}
