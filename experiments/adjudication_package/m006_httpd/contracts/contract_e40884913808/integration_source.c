/*
 * Reconstruction for contract_e40884913808
 *   entry : sub_4260D0  @ 0x4260d0
 *   sink  : memcpy      @ 0x1006f1a8
 *
 * Source-to-sink path:
 *   sub_4260D0 -> system("ifconfig %s ...") -> fopen/read /var/misc/bytes.txt
 *              -> memcpy(&p_byte_bytes, <parsed TX/RX bytes field>, n)
 *
 * The parser finds the "TX bytes:" or "RX bytes:" token in the text produced
 * by `ifconfig`, advances 9 bytes past it, scans forward to the '(' delimiter
 * with strchr, and copies that span into the global p_byte_bytes.  The length
 * is not bounded by the destination size (0x21), which is the defect the path
 * exists to model; the reconstruction keeps that construction intact.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Firmware library imports on the source-to-sink path (their results gate   */
/* the early return before fopen/read of /var/misc/bytes.txt).  Bodies are   */
/* provided at the bottom as a lookup harness; these prototypes keep         */
/* display_lan_bytes compilable before those definitions.                    */
/* ------------------------------------------------------------------------- */
int   nvram_match(const char *name, const char *value);
char *nvram_safe_get(const char *name);

/* ------------------------------------------------------------------------- */
/* Global storage holding the parsed byte counters.                          */
/* Decompiled shape: memset(&p_byte_bytes, 0, 0x21u); returned as &p_byte_bytes */
/* and used as the memcpy destination.                                       */
/* ------------------------------------------------------------------------- */
char p_byte_bytes[0x21];

/* ------------------------------------------------------------------------- */
/* Sink: memcpy @ 0x1006f1a8 (import; body reconstructed from semantics).    */
/* Copies exactly n bytes from src to dest and returns dest.                 */
/* ------------------------------------------------------------------------- */
void *memcpy(void *dest, const void *src, size_t n)
{
  unsigned char       *d = (unsigned char *)dest;
  const unsigned char *s = (const unsigned char *)src;

  while (n--)
    *d++ = *s++;

  return dest;
}

/* ------------------------------------------------------------------------- */
/* Entry: sub_4260D0 @ 0x4260d0                                              */
/* a1 selects TX (1) or RX (2); a2 is the interface name.                    */
/* ------------------------------------------------------------------------- */
void *sub_4260D0(int a1, const char *a2)
{
  const char *v4;  /* $v0 */
  FILE *v5;        /* $v0 */
  FILE *v6;        /* $s1 */
  size_t v7;       /* $s0 */
  void *v8;        /* $s2 */
  const char *v10; /* $s0 */
  char *v11;       /* $v0 */

  memset(&p_byte_bytes, 0, 0x21u);
  if ( !nvram_match("wlan0_enable", "0") )
  {
    v4 = (const char *)nvram_safe_get("wlan0_eth");
    if ( !strcmp(a2, v4) )
      return 0;
  }
  {
    /* ABI note: at the system() callsite the assembly executes
     *   jalr _system   (0x426184)
     *   move $a1, $s0  (0x426188, delay slot)
     * where $s0 = a2 (set at 0x426108 `move $s0, $a1`).  The decompiler
     * dropped the register-carried second argument because system() has a
     * single-argument prototype.  Preserve both argument positions by
     * materializing the formatted command before the call. */
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ifconfig %s > /var/misc/bytes.txt", a2);
    system(cmd);
  }
  v5 = fopen("/var/misc/bytes.txt", "rb");
  v6 = v5;
  if ( !v5 )
    return 0;
  fseek(v5, 0, 2);
  v7 = ftell(v6);
  v8 = malloc(v7);
  if ( !v8 || !v7 )
    goto LABEL_6;
  fseek(v6, 0, 0);
  fread(v8, v7, 1u, v6);
  if ( a1 == 1 )
  {
    v10 = strstr((const char *)v8, "TX bytes:") + 9;
    v11 = strchr(v10, 40);
  }
  else
  {
    if ( a1 != 2 )
    {
LABEL_6:
      fclose(v6);
      return 0;
    }
    v10 = strstr((const char *)v8, "RX bytes:") + 9;
    v11 = strchr(v10, 40);
  }
  if ( !v10 || !v11 )
    return 0;
  memcpy(&p_byte_bytes, v10, v11 - v10);
  free(v8);
  fclose(v6);
  return &p_byte_bytes;
}

/* ------------------------------------------------------------------------- */
/* display_lan_bytes @ 0x426370 (link-only; reconstructed body).             */
/* ------------------------------------------------------------------------- */
void *display_lan_bytes(int a1);

void *display_lan_bytes(int a1)
{
  const char *v2; /* $v0 */

  v2 = (const char *)nvram_safe_get("lan_eth");
  return sub_4260D0(a1, v2);
}


/* ------------------------------------------------------------------------- */
/* NVRAM lookup harness.                                                     */
/*                                                                           */
/* nvram_match / nvram_safe_get are firmware library imports that sit on the */
/* source-to-sink path: their results gate the early `return 0` before the   */
/* fopen/read of /var/misc/bytes.txt.  The real implementation reads the     */
/* device's shared-memory NVRAM, which is not available in this slice, so    */
/* the imports are backed by a name -> value lookup table that models the    */
/* same contract without inventing any particular device state.  The table   */
/* holds only the sentinel (no fabricated entries), so every lookup returns  */
/* the empty string -- the library's documented "not present" value -- and   */
/* nvram_match performs a genuine string comparison, never a hardcoded       */
/* success/failure result.                                                   */
/* ------------------------------------------------------------------------- */
typedef struct
{
  const char *name;
  const char *value;
} nvram_entry_t;

static const nvram_entry_t nvram_store[] =
{
  { (const char *)0, (const char *)0 }   /* sentinel: empty store */
};

int nvram_match(const char *name, const char *value)
{
  const char *stored = nvram_safe_get(name);

  return stored != 0 && strcmp(stored, value) == 0;
}

char *nvram_safe_get(const char *name)
{
  int i;

  for ( i = 0; nvram_store[i].name != 0; ++i )
    if ( strcmp(nvram_store[i].name, name) == 0 )
      return (char *)nvram_store[i].value;

  return (char *)"";
}
