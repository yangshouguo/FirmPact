/*
 * Reconstructed source-to-sink path (contract_d71f3ff475cf).
 *
 * Entry : weblogin_log (0x405c70)
 * Sink  : strcpy       (0x43aef4, external libc import)
 * Taint : sub_405B80   (0x405b80) logging wrapper, consumes the %s argument.
 *
 * MIPS o32 ABI: a0/a1 carry the two arguments of weblogin_log
 * (a1 is the remote-address string pointer, a2 in the recovered variadic
 * callsites); variadic arguments of sub_405B80 follow the fixed
 * (int, const char *) pair, exactly as recovered at callsite 0x405d60.
 */

#include <stdarg.h>
#include <string.h>

/*
 * External sink. The firmware exports no body for 0x43aef4
 * (disassembly fallback: ".extern strcpy"); it is the imported libc routine
 * reached via the GOT/PLT. Kept as an external call, not reimplemented.
 */
extern char *strcpy(char *dest, const char *src);

/* Logging back-end reached by sub_405B80 (0x43ad60 -> vsyslog). */
extern void vsyslog(int priority, const char *format, va_list ap);

/* --- Taint-closure callee: sub_405B80 (0x405b80) ---------------------- */
void sub_405B80(int a1, const char *a2, ...)
{
  va_list ap; /* [sp+30h] [+Ch] BYREF */

  va_start(ap, a2);
  vsyslog(a1, a2, ap);
}

/* --- Entry function: weblogin_log (0x405c70) -------------------------- */
int weblogin_log(int a1, char *a2)
{
  char s[40]; /* [sp+18h] [-28h] BYREF */

  if ( a2 )
  {
    if ( !strncmp(a2, "::ffff:", 7u) )
    {
      memset(s, 0, sizeof(s));
      strcpy(s, a2);
      a2[0] = 0;
      a2[1] = 0;
      a2[2] = 0;
      a2[3] = 0;
      strcpy(a2, &s[7]);
    }
    if ( a1 >= 0 )
    {
      if ( !a1 )
        sub_405B80(229, "Web login success from %s", a2);
    }
    else if ( a1 >= -4 )
    {
      sub_405B80(228, "Web login failure from %s", a2);
    }
    else if ( a1 == -5 )
    {
      sub_405B80(229, "Web logout from %s", a2);
    }
  }
  return 0;
}
