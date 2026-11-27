/*
 * Reconstruction of source-to-sink path for contract_5e12972c13a1.
 *
 * Entry: sub_426478 (0x426478)
 * Sink:  sprintf  (0x1006f024, libc, provided via <stdio.h>)
 *
 * Path: sub_426478 reads interface statistics files and formats a numeric
 *       packet counter into the global buffer p_pkts via sprintf.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_5e12972c13a1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef _DWORD_DEFINED
#define _DWORD_DEFINED
typedef unsigned int _DWORD;
#endif

/* ---- global storage used by the source-to-sink path ---- */
char p_pkts[0x21];

int dword_10006950;
int dword_10006974;
int dword_10006998;
int dword_100069BC;
int dword_100069E0;
int dword_10006A04;
int dword_10006A28;
int dword_10006A4C;
int dword_10006A70;

/* ---- nvram storage + accessors (linkable reconstructed bodies) ---- */
typedef struct {
  const char *name;
  const char *value;
} nvram_entry_t;

nvram_entry_t nvram_store[] = {
  { "wan_eth", "eth0" },
  { "lan_eth", "eth1" },
  { "wlan0_eth", "eth2" },
  { "wlan0_enable", "1" },
  { 0, 0 }
};

char *nvram_safe_get(const char *name)
{
  int i;

  for ( i = 0; nvram_store[i].name; ++i )
    if ( strcmp(nvram_store[i].name, name) == 0 )
      return (char *)nvram_store[i].value;
  return (char *)"";
}

int nvram_match(const char *name, const char *value)
{
  return strcmp(nvram_safe_get(name), value) == 0;
}

char *sub_426478(unsigned int a1, const char *a2)
{
  int v4;                    // $s5
  const char *v5;            // $v0
  int v6;                    // $v0
  char *v7;                  // $v1 (return-value register)
  FILE *v8;                  // $v0
  FILE *v9;                  // $s2
  size_t v10;                // $s0
  void *v11;                 // $s4
  const char *v13;           // $s0
  char *v14;                 // $v0
  const char *v15;           // $v0
  int v16;                   // $s0
  int v17;                   // $v0
  const char *v18;           // $s0
  char *v19;                 // $v0
  const char *v20;           // $v0
  const char *v21;           // $s0
  char *v22;                 // $v0
  const char *v23;           // $s1
  const char *v24;           // $s0
  char *v25;                 // $v0
  int v26;                   // $v0
  int v27;                   // $s1
  const char *v28;           // $v0
  int v29;                   // $s0
  int v30;                   // $v0
  const char *v31;           // $v0
  const char *v32;           // $v0
  const char *v33;           // $v0
  const char *v34;           // $v0
  const char *v35;           // $v0
  const char *v36;           // $v0
  _DWORD dest[8];            // [sp+18h] [-50h] BYREF
  char v38;                  // [sp+38h] [-30h]
  char nptr[4];              // [sp+40h] [-28h] BYREF
  int v40;                   // [sp+44h] [-24h]
  int v41;                   // [sp+48h] [-20h]
  int v42;                   // [sp+4Ch] [-1Ch]
  int v43;                   // [sp+50h] [-18h]
  int v44;                   // [sp+54h] [-14h]
  int v45;                   // [sp+58h] [-10h]
  int v46;                   // [sp+5Ch] [-Ch]
  char v47;                  // [sp+60h] [-8h]

  memset(dest, 0, sizeof(dest));
  v38 = 0;
  *(_DWORD *)nptr = 0;
  v40 = 0;
  v41 = 0;
  v42 = 0;
  v43 = 0;
  v44 = 0;
  v45 = 0;
  v46 = 0;
  v47 = 0;
  (void)v38;
  (void)v40;
  (void)v41;
  (void)v42;
  (void)v43;
  (void)v44;
  (void)v45;
  (void)v46;
  (void)v47;
  memset(p_pkts, 0, 0x21u);
  v4 = 0;
  if ( !nvram_match("wlan0_enable", "0") )
  {
    v5 = (const char *)nvram_safe_get("wlan0_eth");
    v6 = strcmp(a2, v5);
    v7 = 0;
    if ( !v6 )
      return v7;
  }
  sink_hook_system("ifconfig %s > /var/misc/pkts.txt");
  v8 = fopen("/var/misc/pkts.txt", "rb");
  v9 = v8;
  v7 = 0;
  if ( !v8 )
    return v7;
  fseek(v8, 0, 2);
  v10 = ftell(v9);
  v11 = malloc(v10);
  if ( !v11 || !v10 )
    goto LABEL_6;
  fseek(v9, 0, 0);
  fread(v11, v10, 1u, v9);
  if ( a1 != 2 )
  {
    if ( a1 >= 3 )
    {
      if ( a1 == 3 )
      {
        v21 = strstr((const char *)v11, "dropped") + 8;
        v22 = strstr(v21, "overruns");
        v23 = v22;
        if ( !v21 || !v22 )
          return 0;
        memcpy(dest, v21, v22 - v21);
        v24 = strstr(v23, "dropped") + 8;
        v25 = strstr(v24, "overruns");
        v7 = 0;
        if ( v24 && v25 )
        {
          memcpy(nptr, v24, v25 - v24);
          v27 = atoi((const char *)dest);
          v26 = atoi(nptr);
          sprintf(p_pkts, "%lu", (unsigned long)(v27 + v26));
          v28 = (const char *)nvram_safe_get("wan_eth");
          if ( strcmp(a2, v28) )
          {
            v34 = (const char *)nvram_safe_get("lan_eth");
            if ( strcmp(a2, v34) )
            {
              v36 = (const char *)nvram_safe_get("wlan0_eth");
              if ( strcmp(a2, v36) )
                goto LABEL_17;
              v29 = atoi(p_pkts);
              v30 = atoi((const char *)&dword_10006950);
            }
            else
            {
              v29 = atoi(p_pkts);
              v30 = atoi((const char *)&dword_100069BC);
            }
          }
          else
          {
            v29 = atoi(p_pkts);
            v30 = atoi((const char *)&dword_10006A28);
          }
          v4 = v29 - v30;
LABEL_17:
          memset(p_pkts, 0, 0x21u);
          sprintf(p_pkts, "%lu", (unsigned long)v4);
          free(v11);
          fclose(v9);
          return p_pkts;
        }
        return v7;
      }
    }
    else if ( a1 == 1 )
    {
      v13 = strstr((const char *)v11, "TX packets:") + 11;
      v14 = strstr(v13, "errors:");
      v7 = 0;
      if ( v13 && v14 )
      {
        memcpy(p_pkts, v13, v14 - v13);
        v15 = (const char *)nvram_safe_get("wan_eth");
        if ( strcmp(a2, v15) )
        {
          v32 = (const char *)nvram_safe_get("lan_eth");
          if ( strcmp(a2, v32) )
          {
            v35 = (const char *)nvram_safe_get("wlan0_eth");
            if ( strcmp(a2, v35) )
              goto LABEL_17;
            v16 = atoi(p_pkts);
            v17 = atoi((const char *)&dword_10006998);
          }
          else
          {
            v16 = atoi(p_pkts);
            v17 = atoi((const char *)&dword_10006A04);
          }
        }
        else
        {
          v16 = atoi(p_pkts);
          v17 = atoi((const char *)&dword_10006A70);
        }
LABEL_16:
        v4 = v16 - v17;
        goto LABEL_17;
      }
      return v7;
    }
LABEL_6:
    fclose(v9);
    return 0;
  }
  v18 = strstr((const char *)v11, "RX packets:") + 11;
  v19 = strstr(v18, "errors:");
  v7 = 0;
  if ( v18 && v19 )
  {
    memcpy(p_pkts, v18, v19 - v18);
    v20 = (const char *)nvram_safe_get("wan_eth");
    if ( strcmp(a2, v20) )
    {
      v31 = (const char *)nvram_safe_get("lan_eth");
      if ( strcmp(a2, v31) )
      {
        v33 = (const char *)nvram_safe_get("wlan0_eth");
        if ( strcmp(a2, v33) )
          goto LABEL_17;
        v16 = atoi(p_pkts);
        v17 = atoi((const char *)&dword_10006974);
      }
      else
      {
        v16 = atoi(p_pkts);
        v17 = atoi((const char *)&dword_100069E0);
      }
    }
    else
    {
      v16 = atoi(p_pkts);
      v17 = atoi((const char *)&dword_10006A4C);
    }
    goto LABEL_16;
  }
  return v7;
}

/* Caller of the entry function; body reconstructed from its decompile. */
char *display_wan_pkts(unsigned int a1)
{
  const char *v2;            // $v0

  v2 = (const char *)nvram_safe_get("wan_eth");
  return sub_426478(a1, v2);
}
