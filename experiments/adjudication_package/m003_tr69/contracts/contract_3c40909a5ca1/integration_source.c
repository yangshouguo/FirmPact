/*
 * Reconstructed source-to-sink path.
 *
 * contract: contract_3c40909a5ca1
 * entry   : sub_479AA0 (0x479AA0)
 * sink    : system   (0x58C4D0, imported libc symbol)
 *
 * Path functions reconstructed from their IDA decompile:
 *   sub_479AA0  0x479AA0  entry
 *   getTheValue 0x43D224  taint closure
 *   tc_printf   0x444918  taint closure (variadic)
 *   os_malloc   0x429D58  taint closure
 *   sub_444894  0x444894  taint closure
 *
 * The sink `system` is an external libc import (`.extern system`), so it is
 * provided through <stdlib.h>; there is no firmware body to reconstruct.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>

/* ------------------------------------------------------------------ */
/* Globals referenced by the reconstructed bodies.                     */
/* ------------------------------------------------------------------ */

/* Debug-enable flag consulted by tc_printf. Declared externally in the
 * firmware image; defined here so the artifact links standalone. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_3c40909a5ca1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
unsigned char dbg_cwmp = 0;

/* Outstanding-allocation counter maintained by os_malloc. */
unsigned int os_malloc_mib = 0;

/* ------------------------------------------------------------------ */
/* Forward declarations (firmware callees / path members).             */
/* ------------------------------------------------------------------ */

/* Variadic debug logger reached on the TR069 error path of the entry. */
extern int tcdbg_printf(const char *format, ...);

int  tc_printf(char *format, ...);
int  sub_444894(char *s);
void *os_malloc(size_t a1);
int  getTheValue(char **a1, uint32_t *a2, int a3, const char *a4);

/* ------------------------------------------------------------------ */
/* sub_444894 (0x444894)                                               */
/* Writes a chunk of the debug message to /proc/tc3162/dbg_msg.        */
/* ------------------------------------------------------------------ */
int sub_444894(char *s)
{
  FILE *v2; // $v0
  FILE *v3; // $s0
  int (*v4)(const char *); // $t9
  const char *v5; // $a0

  v2 = fopen("/proc/tc3162/dbg_msg", "w");
  v3 = v2;
  if ( v2 )
  {
    fputs(s, v2);
    v5 = (const char *)v3;
    v4 = (int (*)(const char *))&fclose;
  }
  else
  {
    v4 = (int (*)(const char *))&puts;
    v5 = "open /proc/tc3162/dbg_msg fail";
  }
  return v4(v5);
}

/* ------------------------------------------------------------------ */
/* tc_printf (0x444918)                                                */
/* Chunked variadic debug print; emits 64-byte chunks via sub_444894.  */
/* ------------------------------------------------------------------ */
int tc_printf(char *format, ...)
{
  int result; // $v0
  int v2; // $s2
  char v3; // $s0
  int v4; // $s3
  char *v5; // $s1
  int v6; // $v1
  char s[2564]; // [sp+1Ch] [-A04h] BYREF
  va_list arg; // [sp+A3Ch] [+1Ch] BYREF

  va_start(arg, format);
  result = (unsigned char)dbg_cwmp;
  if ( dbg_cwmp )
  {
    vsprintf(s, format, arg);
    v2 = strlen(s);
    result = 0;
    while ( 1 )
    {
      v4 = result + 64;
      v5 = &s[result + 64];
      v6 = v2 < 65;
      if ( v2 <= 0 )
        break;
      v2 -= 64;
      if ( v6 )
        return sub_444894(&s[result]);
      v3 = *v5;
      *v5 = 0;
      sub_444894(&s[result]);
      result = v4;
      *v5 = v3;
    }
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* os_malloc (0x429D58)                                                */
/* Thin malloc wrapper that tracks outstanding allocations.            */
/* ------------------------------------------------------------------ */
void *os_malloc(size_t a1)
{
  void *v1; // $s0

  v1 = malloc(a1);
  if ( v1 )
    ++os_malloc_mib;
  else
    tc_printf("\r\nno enough  memory!");
  return v1;
}

/* ------------------------------------------------------------------ */
/* getTheValue (0x43D224)                                              */
/* Duplicates the 4th argument into a fresh buffer and publishes it    */
/* through the two out-parameters.                                     */
/* ------------------------------------------------------------------ */
int getTheValue(char **a1, uint32_t *a2, int a3, const char *a4)
{
  size_t v4; // $v0
  char *dest; // [sp+18h] [+18h]
  char v7[260]; // [sp+1Ch] [+1Ch] BYREF

  v4 = strlen(a4);
  dest = (char *)os_malloc(v4 + 1);
  if ( dest )
  {
    strcpy(dest, a4);
    *a1 = dest;
    *a2 = *(uint32_t *)(a3 + 44);
    return 0;
  }
  else
  {
    sprintf(v7, "\r\nos_malloc fails for %s !", (const char *)a3);
    tc_printf(v7);
    return -1;
  }
}

/* ------------------------------------------------------------------ */
/* sub_479AA0 (0x479AA0)  ENTRY                                        */
/* Captures "free" output into /var/memorystatus, scans the first line */
/* containing "Mem", tokenizes it, and forwards the token buffer to    */
/* getTheValue.                                                        */
/* ------------------------------------------------------------------ */
int sub_479AA0(char **a1, uint32_t *a2, int a3)
{
  char *i; // $v0
  FILE *stream; // [sp+28h] [+28h]
  char *haystack; // [sp+2Ch] [+2Ch]
  char v7; // [sp+30h] [+30h] BYREF
  uint32_t v8[4]; // [sp+40h] [+40h] BYREF
  int v9; // [sp+50h] [+50h] BYREF
  int v10; // [sp+54h] [+54h]
  int v11; // [sp+58h] [+58h]
  int v12; // [sp+5Ch] [+5Ch]
  int v13; // [sp+60h] [+60h] BYREF
  int v14; // [sp+64h] [+64h]
  int v15; // [sp+68h] [+68h]
  int v16; // [sp+6Ch] [+6Ch]
  int v17; // [sp+70h] [+70h] BYREF
  int v18; // [sp+74h] [+74h]
  int v19; // [sp+78h] [+78h]
  int v20; // [sp+7Ch] [+7Ch]
  int v21; // [sp+80h] [+80h] BYREF
  int v22; // [sp+84h] [+84h]
  int v23; // [sp+88h] [+88h]
  int v24; // [sp+8Ch] [+8Ch]

  memset(v8, 0, sizeof(v8));
  v9 = 0;
  v10 = 0;
  v11 = 0;
  v12 = 0;
  v13 = 0;
  v14 = 0;
  v15 = 0;
  v16 = 0;
  v17 = 0;
  v18 = 0;
  v19 = 0;
  v20 = 0;
  v21 = 0;
  v22 = 0;
  v23 = 0;
  v24 = 0;
  sink_hook_system("free > /var/memorystatus");
  stream = fopen("/var/memorystatus", "r");
  if ( stream )
  {
    haystack = (char *)malloc(0x100u);
    for ( i = fgets(haystack, 256, stream); i; i = fgets(haystack, 256, stream) )
    {
      if ( strstr(haystack, "Mem") )
      {
        sscanf(haystack, "%s %s %s %s %s %s", &v7, v8, &v9, &v13, &v17, &v21);
        break;
      }
    }
    free(haystack);
    fclose(stream);
    return getTheValue(a1, a2, a3, (const char *)v8);
  }
  else
  {
    tcdbg_printf("[TR069]Create memory status file fail!\n");
    return -1;
  }
}


/* firmfuzz: reconstructed bodies backfilled from cache for: tcdbg_printf */
int tcdbg_printf(const char *fmt, ...)
{
  int r;
  va_list ap;

  va_start(ap, fmt);
  r = vprintf(fmt, ap);
  va_end(ap);
  return r;
}
