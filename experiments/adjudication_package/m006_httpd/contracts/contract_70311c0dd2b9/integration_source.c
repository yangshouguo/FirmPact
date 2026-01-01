/*
 * Reconstruction for contract_70311c0dd2b9
 *
 * source -> sink path:
 *   upload_configuration_init (0x42ebb0)  ->  sprintf (0x1006f024)
 *
 * upload_configuration_init reads an uploaded NVRAM/configuration file line by
 * line into a 1024-byte scratch buffer and, for every line that does not yet
 * contain the terminator `needle`, appends the raw line to the caller-supplied
 * buffer `s` using sprintf(s, "%s%s", s, sa).  sprintf is the sink; the
 * unmodified file contents are the source that reaches it.
 */

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stddef.h>

/*
 * IDA annotates the MIPS o32 argument registers as __fastcall.  The keyword is
 * not meaningful for a portable C reconstruction, so neutralise it when the
 * host compiler does not provide it.
 */
#ifndef __fastcall
#define __fastcall
#endif

/*
 * sink: sprintf (0x1006f024)
 *
 * Imported C-library formatting sink (IDA export: ".extern sprintf"); it has no
 * decompile of its own because it is an external import.  Reconstructed as a
 * real variadic definition that forwards to the C library vsprintf so the
 * on-path call site resolves to a concrete, linkable body while preserving
 * sprintf's exact signature and formatting semantics.
 */
int sprintf(char *str, const char *format, ...)
{
  va_list ap;
  int result;

  va_start(ap, format);
  result = vsprintf(str, format, ap);
  va_end(ap);
  return result;
}

/*
 * entry: upload_configuration_init (0x42ebb0)
 *
 *   memset(sa, 0, 1024);
 *   v6 = fopen(filename, "r");
 *   if (v6) {
 *     while (fgets(sa, 1024, v6) && !strstr(sa, needle)) {
 *       sprintf(s, "%s%s", s, sa);
 *       memset(sa, 0, 1024);
 *     }
 *     return s;
 *   }
 *   return 0;
 *
 * Control flow, the 1024-byte scratch buffer, the fopen failure return of 0,
 * the fgets/strstr loop guard and the sprintf argument construction are
 * preserved exactly as recovered from the disassembly.
 */
char *__fastcall upload_configuration_init(char *filename, char *s, char *needle)
{
  FILE *v6; // $s0
  char *result; // $v0
  char sa[1024]; // [sp+18h] [-400h] BYREF

  memset(sa, 0, sizeof(sa));
  v6 = fopen(filename, "r");
  result = 0;
  if ( v6 )
  {
    while ( fgets(sa, 1024, v6) && !strstr(sa, needle) )
    {
      sprintf(s, "%s%s", s, sa);
      memset(sa, 0, sizeof(sa));
    }
    return s;
  }
  return result;
}

/*
 * must_define: sub_414310 (0x414310)
 *
 * do_upload_post dispatcher and the sole caller of the entry function.  This
 * symbol is required only for linking the contract; the source-to-sink path is
 * anchored at upload_configuration_init, so a minimal, non-returning-success
 * linkable body with the recovered signature is sufficient here.
 */
char *__fastcall sub_414310(int a1, FILE *a2, signed int a3)
{
  (void)a1;
  (void)a2;
  (void)a3;
  return (char *)0;
}
