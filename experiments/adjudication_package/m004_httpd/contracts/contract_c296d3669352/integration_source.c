/*
 * Reconstruction of contract_c296d3669352
 * entry_function: sub_40BB50 (0x40bb50) -> sink: fwrite (0x42501c)
 *
 * Reconstructed from IDA decompile + disassembly.
 *
 * ABI notes recovered from the MIPS disassembly (0x40BB50):
 *   - $a0 = format (variadic format string), remaining args promoted to the
 *     overflow argument area, captured with va_start(arg, format).
 *   - vsnprintf(s, 0x1000, format, arg) result ($v0) is captured into $s0
 *     via the fopen delay slot -> v1 (byte count written to the sink).
 *   - fopen("/dev/console", "w") result ($v0) -> $s1 -> v2 (stream).
 *   - fwrite(s, 1, v1, v2): ptr=s, size=1, n=v1, stream=v2 (sink callsite).
 *   - fclose(v2) return value is the function result.
 *
 * The sink fwrite (0x42501c) and the libc entry points vsnprintf/fopen/fclose
 * are genuine external libc symbols (disassembly-fallback: ".extern fwrite"),
 * so they are provided by the C library and are not re-implemented here.
 */

#include <stdio.h>
#include <stdarg.h>
#include <stddef.h>

int sub_40BB50(char *format, ...)
{
  size_t v1;      // $s0
  FILE *v2;       // $s1
  char s[4100];   // [sp+1Ch] [-1004h] BYREF
  va_list arg;    // [sp+1034h] [+14h] BYREF

  va_start(arg, format);
  v1 = vsnprintf(s, 0x1000u, format, arg);
  v2 = fopen("/dev/console", "w");
  fwrite(s, 1u, v1, v2);
  return fclose(v2);
}
