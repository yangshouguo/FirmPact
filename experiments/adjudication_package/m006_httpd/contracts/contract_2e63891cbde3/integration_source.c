/*
 * func-name: get_if_macaddr
 * func-address: 0x428008
 *
 * Reconstruction of the source-to-sink path:
 *     get_if_macaddr --> memset(p_pkts, 0, 0x21)
 *
 * The entry function clears the global scratch buffer `p_pkts` with the
 * memset sink at 0x1006f060 (args: $a0 = &p_pkts, $a1 = 0, $a2 = 0x21), then
 * dispatches on the interface index, dumps `ifconfig` output to
 * /var/tmp/mac.txt, parses the "HWaddr " field into the caller-supplied
 * buffer and returns atoi(p_pkts).
 *
 * Control flow, label structure (LABEL_12 / LABEL_5), branch order and the
 * cleanup/error path are preserved from the firmware.
 *
 * ABI note (assembly 428268-428294): for the interface branches the return
 * value of nvram_safe_get(name) is loaded into $a1 and passed as the format
 * argument of _system("ifconfig %s > /var/tmp/mac.txt", value). The IDA
 * decompiler dropped that register-carried argument; it is recovered here.
 */

#include <stdio.h>
#include <string.h>

/* IDA pseudo-types preserved for a faithful representation of the binary. */
#ifndef _DWORD
#define _DWORD unsigned int
#endif
#ifndef _BYTE
#define _BYTE unsigned char
#endif

/* Global scratch buffer zeroed by the memset sink at function entry. */
char p_pkts[33];

/* Imported runtime routines used on the reconstructed path. */
extern void *malloc(size_t n);
extern void free(void *p);
extern int atoi(const char *nptr);
/* Firmware _system import: format string plus optional %s substitution value
 * (ABI: $a0 = format, $a1 = value). */
extern int system(const char *fmt, ...);

/* Firmware NVRAM accessor; body reconstructed below. */
char *nvram_safe_get(const char *name);

int get_if_macaddr(int a1, char *a2)
{
  FILE *v4; // $v0
  FILE *v5; // $s2
  size_t v6; // $s1
  void *v7; // $s3
  char *v9; // $v0
  int v10; // $a0
  int v11; // $a1
  int v12; // $v1
  const char *v13; // $a0

  memset(p_pkts, 0, 0x21u);
  if ( a1 == 1 )
  {
    v13 = "lan_eth";
    goto LABEL_12;
  }
  if ( a1 >= 2 )
  {
    if ( a1 == 2 )
    {
      v13 = "wlan0_eth";
    }
    else
    {
      if ( a1 != 3 )
        goto LABEL_5;
      v13 = "wan_eth";
    }
LABEL_12:
    system("ifconfig %s > /var/tmp/mac.txt", nvram_safe_get(v13));
    goto LABEL_5;
  }
  if ( !a1 )
    system("ifconfig br0 > /var/tmp/mac.txt");
LABEL_5:
  v4 = fopen("/var/tmp/mac.txt", "rb");
  v5 = v4;
  if ( v4
    && (fseek(v4, 0, 2), v6 = ftell(v5), (v7 = malloc(v6)) != 0)
    && v6
    && (fseek(v5, 0, 0), fread(v7, v6, 1u, v5), v9 = strstr((const char *)v7, "HWaddr "), v9 != (char *)-7) )
  {
    v10 = *(_DWORD *)(v9 + 15);
    v11 = *(_DWORD *)(v9 + 19);
    v12 = *(_DWORD *)(v9 + 11);
    *(_DWORD *)a2 = *(_DWORD *)(v9 + 7);
    *(_DWORD *)(a2 + 4) = v12;
    *(_DWORD *)(a2 + 8) = v10;
    *(_DWORD *)(a2 + 12) = v11;
    *(_BYTE *)(a2 + 16) = v9[23];
    *(_BYTE *)(a2 + 17) = 0;
    printf("macaddr =%s\n", (const char *)a2);
    free(v7);
    fclose(v5);
    return atoi(p_pkts);
  }
  else
  {
    strcpy(a2, "00:00:00:00:00:00");
    memcpy(a2, "00:00:00:00:", 12);
    return -1;
  }
}


/* Firmware NVRAM accessor: iterate the global name/value store and return the
 * matching value, or "" when the key is absent. */
typedef struct
{
  const char *name;
  const char *value;
} nvram_pair_t;

static nvram_pair_t nvram_store[] = {
  { (const char *)0, (const char *)0 }
};

char *nvram_safe_get(const char *name)
{
  int i;
  for ( i = 0; nvram_store[i].name; ++i )
    if ( strcmp(nvram_store[i].name, name) == 0 )
      return (char *)nvram_store[i].value;
  return (char *)"";
}
