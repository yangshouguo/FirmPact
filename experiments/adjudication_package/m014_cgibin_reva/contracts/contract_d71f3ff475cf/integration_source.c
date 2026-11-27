/*
 * func-name: weblogin_log
 * func-address: 0x405cf0
 * export-type: decompile
 * callers: 0x40aaec
 * callees: 0x405c00, 0x43c048, 0x43c090, 0x43c184
 *
 * Source-to-sink entry. Preserves the a2 -> strcpy(s, a2) propagation and the
 * a2 -> sub_405C00(229/228, "<fmt>", a2) variadic logging callsites.
 */

#include <string.h>
#include <syslog.h>
#include <stdarg.h>

typedef unsigned char _BYTE;

/* Variadic logging closure (0x405c00); forwarded va_list is handed to vsyslog. */
void sub_405C00(int a1, const char *a2, ...);

int weblogin_log(int a1, int a2)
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
        sub_405C00(229, "Web login success from %s", a2);
    }
    else if ( a1 >= -4 )
    {
      sub_405C00(228, "Web login failure from %s", a2);
    }
    else if ( a1 == -5 )
    {
      sub_405C00(229, "Web logout from %s", a2);
    }
  }
  return 0;
}
