/*
 * Reconstruction of the source-to-sink path:
 *   get_ifconfig_resetting_bytes (0x42cec4)  ->  fopen (0x1006f070)
 * contract: contract_a3e76b767548
 * entry function: get_ifconfig_resetting_bytes
 * sink function:  fopen (libc import @ 0x1006f070)
 *
 * The entry body below is reproduced from the IDA decompile (42CEC4.c) with
 * its control flow, loop, cleanup and sink-argument construction preserved.
 * fopen itself has no decompile (IDA disassembly-fallback); it is resolved to
 * the platform/libc file-open endpoint rather than being re-implemented here.
 *
 * _system is the firmware's variadic format-wrapper (MIPS uClibc `_system`):
 *   int _system(const char *fmt, ...)  -- formats the command, then runs it.
 * The disassembly passes the interface name as the trailing vararg at all
 * four callsites: 42D184/42D190 (i==0: nvram_safe_get("wan_eth")),
 * 42D1BC/42D1C8 (i==1: nvram_safe_get("lan_eth")), 42D1FC-42D204 path
 * (i==2: nvram_safe_get("wlan0_eth")), and 42D258/42D278 (i==3: "ath1"/"ath0").
 */

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>

/* --- external firmware callees (outside this source-to-sink slice) --- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_a3e76b767548/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
char *nvram_safe_get(const char *name);
void *nvram_match(const char *name, const char *value);
int   _system(const char *fmt, ...);

/* fopen / fgets / fclose / sscanf / puts are provided by <stdio.h>.
 * fopen is the sink endpoint and is resolved by the platform at link time. */

/* --- NVRAM-derived counters (per-interface indices 0..3) --- */
unsigned long rx_packets_on_resetting[4];
unsigned long rx_dropped_on_resetting[4];
unsigned long tx_packets_on_resetting[4];
unsigned long tx_dropped_on_resetting[4];
unsigned long collisions_on_resetting[4];
int error_on_resetting[4];

FILE *get_ifconfig_resetting_bytes(void)
{
  int i;               /* $s3 */
  FILE *result;        /* $v0 */
  FILE *v2;            /* $s1 */
  unsigned int v3;     /* $s0 */
  const char *v4;      /* $a0 */
  char s[80];          /* [sp+20h] [-58h] BYREF */
  unsigned long v6;    /* [sp+70h] [-8h] BYREF */
  unsigned long v7;    /* [sp+74h] [-4h] BYREF */

  memset(s, 0, sizeof(s));
  for ( i = 0; i < 4; ++i )
  {
    if ( i == 1 )
    {
      v4 = "lan_eth";
LABEL_24:
      _system("ifconfig %s > /var/misc/ifconfig_info.txt", nvram_safe_get(v4));
      goto LABEL_6;
    }
    if ( i < 2 )
    {
      if ( !i )
        _system("ifconfig %s > /var/misc/ifconfig_info.txt", nvram_safe_get("wan_eth"));
      goto LABEL_6;
    }
    if ( i == 2 )
    {
      result = (FILE *)nvram_match("wlan0_enable", "0");
      if ( !result )
        return result;
      v4 = "wlan0_eth";
      goto LABEL_24;
    }
    result = (FILE *)nvram_match("wlan1_enable", "0");
    if ( !result )
      return result;
    if ( nvram_match("wlan0_enable", "1") )
      _system("ifconfig %s > /var/misc/ifconfig_info.txt", "ath0");
    else
      _system("ifconfig %s > /var/misc/ifconfig_info.txt", "ath1");
LABEL_6:
    result = sink_hook_fopen("/var/misc/ifconfig_info.txt", "rb");
    v2 = result;
    if ( !result )
      break;
    v3 = 4 * i;
    while ( fgets(s, 80, v2) )
    {
      if ( strstr(s, "RX packets")
        && sscanf(
             s,
             "           RX packets:%lu errors:%lu dropped:%lu overruns:%*lu frame:%*lu",
             &rx_packets_on_resetting[v3 / 4],
             &v6,
             &rx_dropped_on_resetting[v3 / 4]) != 3 )
      {
        puts("sscanf: error 1");
      }
      if ( strstr(s, "TX packets")
        && sscanf(
             s,
             "           TX packets:%lu errors:%lu dropped:%lu overruns:%*lu carrier:%*lu",
             &tx_packets_on_resetting[v3 / 4],
             &v7,
             &tx_dropped_on_resetting[v3 / 4]) != 3 )
      {
        puts("sscanf: error 2");
      }
      if ( strstr(s, "collisions") )
      {
        if ( sscanf(s, "           collisions:%lu txqueuelen:%*lu", &collisions_on_resetting[v3 / 4]) != 1 )
          puts("sscanf: error 3");
      }
      memset(s, 0, sizeof(s));
    }
    error_on_resetting[v3 / 4] = (int)(v6 + v7);
    result = (FILE *)(long)fclose(v2);
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* Backfilled bodies for the firmware callees used by the entry path.  */
/* ------------------------------------------------------------------ */

/* _system: variadic format-wrapper -> formats the command, runs the shell. */
int _system(const char *fmt, ...)
{
  char cmd[256];
  va_list ap;

  va_start(ap, fmt);
  vsnprintf(cmd, sizeof(cmd), fmt, ap);
  va_end(ap);
  return system(cmd);
}

/* --- NVRAM key/value store (populated at runtime by the platform) --- */
typedef struct nvram_entry {
  const char *name;
  const char *value;
} nvram_entry_t;

nvram_entry_t nvram_store[] = {
  { (const char *)0, (const char *)0 }
};

void *nvram_match(const char *name, const char *value)
{
  char *v = nvram_safe_get(name);
  if ( strcmp(v, value) == 0 )
    return v;
  return (void *)0;
}

char *nvram_safe_get(const char *name)
{
  int i;
  for ( i = 0; nvram_store[i].name; ++i )
    if ( strcmp(nvram_store[i].name, name) == 0 )
      return (char *)nvram_store[i].value;
  return (char *)"";
}
