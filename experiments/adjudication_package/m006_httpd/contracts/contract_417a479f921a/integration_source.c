/*
 * Reconstruction for contract contract_417a479f921a
 * source-to-sink path: display_wlan_frames (0x427bb8) -> memcpy (0x1006f1a8)
 *
 * Entry function:
 *   void *__fastcall display_wlan_frames(int a1)
 *
 * Sink function:
 *   memcpy (0x1006f1a8) -- libc import, export-type "disassembly-fallback",
 *   decompile body unavailable ("fallback-reason: decompile returned None").
 *   Given a real, compilable definition below rather than an `extern`
 *   declaration, so the source-to-sink dataflow terminates at an actual body.
 *   The definition implements the standard memcpy semantics (n-byte copy,
 *   returns dest) that the callsite at 0x427dc0 relies on.
 *
 * Reconstructed from the inlined IDA decompile of 0x427BB8, its assembly
 * (427BB8.asm) and the callsite evidence (callsite_evidence/427BB8.json).
 * Control flow, branch order, fallthrough, the early-return leaks, the
 * free/fclose cleanup, the a1==2 source extraction (strstr offsets) and the
 * exact sink-argument construction memcpy(&p_frames, v2, v8 - v2 - 10) are
 * preserved.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdarg.h>
#include <string.h>

/* Prototype for a libc import that is not declared by the headers above.
 * Keeping the declared type identical to the callsite's recovered type
 * char *(*)(const char *haystack, const char *needle). */
char *strstr(const char *haystack, const char *needle);

/* Sink endpoint prototype (memcpy @ 0x1006f1a8) -- real body defined below. */
void *memcpy(void *dest, const void *src, size_t n);

/* ------------------------------------------------------------------------
 * p_frames @ 0x100587a4  -- exported .bss global, sink destination buffer.
 * Treated as a byte/char buffer: the entry copies frame text into it and
 * returns its address (callers, e.g. return_wlan_tx_frames @ 0x41babc, print
 * it with "%s").  Extent inferred from adjacent exported .bss symbols
 * (p_frames 0x100587a4 .. p_real_pkts 0x100587c8 => 0x24 = 36 bytes).
 * ------------------------------------------------------------------------ */
char p_frames[36];

/* nvram_safe_get @ 0x1006f1ec -- libc/firmware import (not on the contract's
 * function list); declared extern.  Its return value is the second (variadic)
 * argument of the _system format-wrapper callsite (427C04: move $a1, $v0). */
char *nvram_safe_get(const char *name);

/* _system @ 0x1006ef94 -- variadic format wrapper (printf-style).  The format
 * string "ifconfig %s > /var/misc/frame.txt" carries a %s conversion whose
 * value is the nvram_safe_get result passed in $a1 at the 0x427c14 callsite,
 * so the call is reconstructed with both arguments. */
int _system(const char *format, ...);

/* ------------------------------------------------------------------------
 * Entry: display_wlan_frames @ 0x427bb8
 *
 * Assembly correspondence (427BB8.asm):
 *   427BF8  jalr nvram_safe_get   a0 = "wlan0_eth"
 *   427C14  jalr _system          a0 = "ifconfig %s > /var/misc/frame.txt"
 *   427C34  jalr fopen            "/var/misc/frame.txt", "rb"
 *   427C5C  jalr fseek            (v3, 0, 2)
 *   427C74  jalr ftell            v6 = ftell(v3)
 *   427C8C  jalr malloc           v7 = malloc(v6)
 *           if (!v7 || !v6) return 0            (loc_427CA8, leaks the stream)
 *   427CD8  jalr fseek            (v3, 0, 0)
 *   427CF4  jalr fread            fread(v7, v6, 1, v3)
 *   427D04  beq a1, 2 -> loc_427D70            (TX-frame extraction branch)
 *   427D0C  free(v7); fclose(v3); if(!v2) return 0; result = &p_frames;
 *           if(!v4) return 0;                     (loc_427D0C / loc_427D40)
 *   427D70  v2 = strstr(v7, "frame:") + 6; v8 = strstr(v2, "TX"); v4 = v8;
 *           if (v2 && v8) memcpy(&p_frames, v2, v8 - v2 - 10);
 *           fallthrough -> loc_427D0C
 *
 * Note on the two-argument _system callsite (0x427c14): assembly sets
 * $a1 = nvram_safe_get("wlan0_eth") (427C04: move $a1, $v0) before the
 * jalr _system, and the format string "ifconfig %s > /var/misc/frame.txt"
 * contains a %s conversion.  _system is therefore a variadic format wrapper,
 * reconstructed as _system(format, nvram_safe_get("wlan0_eth")).
 * ------------------------------------------------------------------------ */
void *display_wlan_frames(int a1)
{
  const char *v2;   /* $s3 */
  FILE *v3;         /* $s1 */
  char *v4;         /* $s4 */
  void *result;     /* $v0 */
  size_t v6;        /* $s0 */
  void *v7;         /* $s2 */
  char *v8;         /* $v0 */

  _system("ifconfig %s > /var/misc/frame.txt", nvram_safe_get("wlan0_eth"));
  v2 = 0;
  v3 = fopen("/var/misc/frame.txt", "rb");
  v4 = 0;
  result = 0;
  if ( v3 )
  {
    fseek(v3, 0, 2);
    v6 = ftell(v3);
    v7 = malloc(v6);
    if ( !v7 || !v6 )
      return 0;
    fseek(v3, 0, 0);
    fread(v7, v6, 1u, v3);
    if ( a1 == 2 )
    {
      v2 = strstr((const char *)v7, "frame:") + 6;
      v8 = strstr(v2, "TX");
      v4 = v8;
      if ( v2 )
      {
        if ( v8 )
          memcpy(&p_frames, v2, v8 - v2 - 10);
      }
    }
    free(v7);
    fclose(v3);
    result = 0;
    if ( v2 )
    {
      result = &p_frames;
      if ( !v4 )
        return 0;
    }
  }
  return result;
}

/* ------------------------------------------------------------------------
 * Sink: memcpy @ 0x1006f1a8
 *   void *(*)(void *dest, const void *src, size_t n)
 *
 * Real, compilable body reproducing the endpoint semantics the callsite
 * (0x427dc0: dest=&p_frames, src=v2, n=v8 - v2 - 10) depends on.  Defined
 * rather than left as an `extern` declaration per the reconstruction rule.
 * ------------------------------------------------------------------------ */
void *memcpy(void *dest, const void *src, size_t n)
{
  char *d = (char *)dest;
  const char *s = (const char *)src;
  size_t i;

  for ( i = 0; i < n; ++i )
    d[i] = s[i];
  return dest;
}


/* ------------------------------------------------------------------------
 * Link-only backfill bodies for internal firmware imports referenced on the
 * entry path.  Neither touches the source-to-sink dataflow: nvram_safe_get's
 * result feeds only the _system format string, and _system's side effect
 * (running the ifconfig command) only produces the external file that is
 * later fread() as the sink source.  These are compilable, linkable bodies
 * only; they must not change the on-path memcpy argument construction.
 * ------------------------------------------------------------------------ */

/* _system @ 0x1006ef94 -- variadic format wrapper around libc system(). */
int _system(const char *format, ...)
{
  va_list ap;
  char cmd[512];

  va_start(ap, format);
  vsnprintf(cmd, sizeof(cmd), format, ap);
  va_end(ap);
  return system(cmd);
}

/* nvram_safe_get @ 0x1006f1ec -- firmware NVRAM lookup.  Simplified to a
 * self-contained body (no external nvram_store table) because its return
 * value does not reach the memcpy sink; original semantics look up the key
 * and fall back to "". */
char *nvram_safe_get(const char *name)
{
  (void)name;
  return (char *)"";
}
