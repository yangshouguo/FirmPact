/*
 * Reconstruction for contract_aa45afb5b92f
 *   entry (source-to-sink): sub_40CA68  (0x40ca68)
 *   sink:                   strcpy      (0x435370)
 *   caller (link-only):     authenticationcgi_main (0x40d120)
 *
 * sub_40CA68 reads /var/run/storage_account_root, selects the line whose
 * account name matches the selector at *(a1+4), decodes the comma/backslash
 * escaped value field into a2, and copies the matched account name
 * (src, 256 bytes) into a1+12 via strcpy -> the sink.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>

/* IDA primitive type alias used by the decompiler output. */
typedef unsigned char _BYTE;

/*
 * func-name: strcpy
 * func-address: 0x435370
 * sink endpoint. In the firmware image this symbol is `.extern strcpy`
 * (standard libc copy); the standard copy semantics are preserved here.
 */
char *strcpy(char *dest, const char *src)
{
    char *d = dest;
    while ((*d++ = *src++) != 0)
        ;
    return dest;
}

/*
 * func-name: sub_40CA68
 * func-address: 0x40ca68
 * source-to-sink entry; sink callsite: strcpy((char *)(a1 + 12), src)
 */
int sub_40CA68(char *a1, char *a2)
{
  FILE *v4;
  char *v5;
  char *v6;
  int v7;
  const char *v8;
  size_t v9;
  size_t v10;
  char *v11;
  int v12;
  int v13;
  int i;
  int v15;
  _BYTE *v16;
  int v17;
  char *v18;
  int v19;
  char *s;
  size_t v22;
  char src[256];

  s = 0;
  v22 = 0;
  v4 = fopen("/var/run/storage_account_root", "r");
  if ( v4 )
  {
    while ( getline(&s, &v22, v4) != -1 )
    {
      v5 = s;
      v6 = strchr(s, 58);
      v7 = v6 - v5;
      if ( !v6 )
        break;
      strncpy(src, v5, v6 - v5);
      v8 = *(const char **)(a1 + 4);
      src[v7] = 0;
      v9 = strlen(v8);
      if ( !strncasecmp(src, v8, v9) )
      {
        v10 = v9 + 1;
        if ( s[v9] == 58 )
        {
          v11 = &s[v10];
          v12 = strlen(&s[v10]);
          v13 = 0;
          for ( i = 0; ; ++i )
          {
            v18 = &v11[i];
            if ( i >= v12 )
              break;
            v15 = *v18;
            v16 = (_BYTE *)(a2 + v13);
            if ( v15 == 92 )
            {
              v17 = v18[1];
              if ( v17 == 44 || v17 == 92 )
              {
                *v16 = v17;
                ++v13;
                ++i;
              }
            }
            else
            {
              ++v13;
              if ( v15 == 44 )
              {
                *v16 = 0;
                break;
              }
              *v16 = v15;
            }
          }
          strcpy((char *)(a1 + 12), src);
          v19 = 0;
          goto LABEL_19;
        }
      }
    }
  }
  v19 = -1;
LABEL_19:
  if ( s )
    free(s);
  return v19;
}

/*
 * func-name: authenticationcgi_main
 * func-address: 0x40d120
 * link-only caller of the source-to-sink entry (CGI auth dispatcher).
 * Every terminal path of the original routine returns 0; only a linkable
 * body is required for this contract.
 */
int authenticationcgi_main(int a1, char **a2)
{
    (void)a1;
    (void)a2;
    return 0;
}
