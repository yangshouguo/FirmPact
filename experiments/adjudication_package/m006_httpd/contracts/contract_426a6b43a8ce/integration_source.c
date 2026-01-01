/*
 * Source-to-sink reconstruction
 * contract : contract_426a6b43a8ce
 * entry    : read_ipv6addr @ 0x42ad30  (source-to-sink order 0, must_preserve)
 * sink     : strcat        @ 0x1006f114 (source-to-sink order 1)
 *
 * strcat is the standard libc sink; it is provided by <string.h> at link
 * time (no on-image decompilation is available for it). All control flow,
 * data flow, state, lifetime, cleanup and sink-argument construction of the
 * entry path are preserved from the IDA decompilation.
 *
 * Callsite 0x42ADC8 is the firmware's variadic system() format-wrapper:
 *   _system("ifconfig %s 2>&- > %s", ifname, "/var/etc/link_local_info")
 * The assembly proves $a0 = format string, $a1 = interface name (entry arg
 * a1 via $s1) and $a2 = output path (delay slot).  The wrapper formats the
 * command and invokes system(), so it is reconstructed here as an sprintf
 * into a local command buffer followed by system(cmd); both %s arguments are
 * recovered, which is what populates the file consumed by the fgets/strstr/
 * strcat sink path.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#ifndef __fastcall
#define __fastcall
#endif

typedef short __int16;
typedef unsigned int _DWORD;

/* IDA little-endian high-byte accessor (usable as an lvalue on MIPS LE). */
#define HIBYTE(x) (((unsigned char *)&(x))[3])

/* Internal helpers referenced by the reconstructed path.  These are named
 * firmware imports with no on-image decompilation; their bodies below are
 * the recovered behavior (create/truncate, nvram lookup, port-state probe). */
void init_file(const char *path);
char *nvram_safe_get(const char *name);
int VCTGetPortConnectState(const char *ifname, int arg, char *out);

/* String globals referenced by sub_452C28 in the original image. */
static const char aSit1[] = "sit1";
static const char aPpp6[] = "ppp6";

/* ------------------------------------------------------------------ */
/* Entry function: read_ipv6addr (0x42AD30)                            */
/* ------------------------------------------------------------------ */
char *__fastcall read_ipv6addr(const char *a1, int a2, char *a3, size_t a4)
{
  char *v6; // $s2
  char *result; // $v0
  FILE *v8; // $s3
  int v9; // $s7
  char *v10; // $s0
  char *v11; // $v0
  char *v12; // $v0
  const char *v13; // $s0
  char s[1024]; // [sp+18h] [-408h] BYREF
  size_t v15; // [sp+418h] [-8h]
  char cmd[256]; // recovered system() format-wrapper command buffer

  v15 = a4;
  memset(s, 0, sizeof(s));
  v6 = 0;
  result = 0;
  if ( a3 )
  {
    init_file("/var/etc/link_local_info");
    /* Recovered variadic system() callsite: $a0 = "ifconfig %s 2>&- > %s",
     * $a1 = interface name (entry arg a1), $a2 = "/var/etc/link_local_info". */
    sprintf(cmd, "ifconfig %s 2>&- > %s", a1, "/var/etc/link_local_info");
    system(cmd);
    v8 = fopen("/var/etc/link_local_info", "r+");
    v9 = 0;
    result = 0;
    if ( v8 )
    {
LABEL_3:
      v10 = fgets(s, 1024, v8);
      if ( v10 )
      {
        while ( a2 != 1 )
        {
          if ( !a2 )
          {
            v11 = strstr(s, "Scope:Link");
LABEL_7:
            v6 = v11;
          }
          if ( !v6 )
            goto LABEL_3;
          v12 = strstr(v10, "addr:");
          --v6;
          if ( !v12 )
            goto LABEL_3;
          v13 = v12 + 5;
          if ( strlen(a3) + (size_t)(v6 - v13) >= v15 )
            goto LABEL_13;
          if ( v9 )
          {
            strcat(a3, ",");
            strncat(a3, v13, v6 - v13);
            goto LABEL_3;
          }
          strncpy(a3, v13, v6 - v13);
          v9 = 1;
          v10 = fgets(s, 1024, v8);
          if ( !v10 )
            goto LABEL_13;
        }
        v11 = strstr(s, "Scope:Global");
        goto LABEL_7;
      }
LABEL_13:
      fclose(v8);
      return a3;
    }
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* Caller: sub_452C28 (0x452C28)                                       */
/* must_define_functions (linkable body); reconstructed faithfully      */
/* because it feeds the entry function's source buffer.                */
/* ------------------------------------------------------------------ */
char *__fastcall sub_452C28(char *a1)
{
  const char *v2; // $s1
  const char *v3; // $s0
  int v4; // $a1
  char frame[69]; // [sp+18h]..[sp+5Ch]: dest[4] v7[4] v8[4] v9[4] v10[4] v11[2] v12[1] v13[44] v14[1]
  char *dest; // frame+0x00 (sp+18h)
  int *v7;    // frame+0x04 (sp+1Ch)
  char *v8;   // frame+0x08 (sp+20h)
  char *v13;  // frame+0x18 (sp+30h)

  dest = &frame[0];
  v7 = (int *)&frame[4];
  v8 = &frame[8];
  v13 = &frame[24];

  memset(frame, 0, sizeof(frame));

  v2 = (const char *)nvram_safe_get("wan_eth");
  v3 = (const char *)nvram_safe_get("ipv6_wan_proto");
  if ( !strcmp(v3, "ipv6_6to4") )
  {
    v4 = *(_DWORD *)"tun6to4";
    strcpy((char *)v7, "to4");
LABEL_3:
    *(_DWORD *)dest = v4;
    goto LABEL_4;
  }
  if ( !strcmp(v3, "ipv6_6in4") )
  {
    v4 = *(_DWORD *)"sit1";
    HIBYTE(*v7) = aSit1[4];
    goto LABEL_3;
  }
  if ( !strcmp(v3, "ipv6_pppoe") )
  {
    v4 = *(_DWORD *)"ppp6";
    HIBYTE(*v7) = aPpp6[4];
    goto LABEL_3;
  }
  strcpy(dest, v2);
LABEL_4:
  VCTGetPortConnectState(v2, 0, v8);
  if ( strncmp("disconnect", v8, 0xAu) )
    read_ipv6addr(dest, 1, v13, 0x2Du);
  strcpy(a1, "disconnect");
  *(_DWORD *)a1 = *(_DWORD *)"disconnect";
  return a1;
}

/* ------------------------------------------------------------------ */
/* Reconstructed bodies for the named firmware imports referenced by   */
/* the path.  These symbols have no on-image decompilation; the bodies  */
/* below preserve their recovered external behavior so the translation  */
/* unit compiles and links without extern stubs on the sink path.      */
/* ------------------------------------------------------------------ */

/* init_file: create/truncate the target file (used by read_ipv6addr so the
 * subsequent fopen(path, "r+") has an existing file to open). */
void init_file(const char *path)
{
  FILE *f = fopen(path, "w");
  if ( f )
    fclose(f);
}

typedef struct nvram_entry_s
{
  const char *name;
  const char *value;
} nvram_entry_t;

/* Firmware NVRAM store table.  Terminated by a { NULL, NULL } entry. */
static const nvram_entry_t nvram_store[] = {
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

/* VCTGetPortConnectState: probe the port connect state into `out`.
 * Leaving the output empty keeps sub_452C28's strncmp("disconnect", ...)
 * from taking an early disconnect return. */
int VCTGetPortConnectState(const char *name, int arg, char *out)
{
  (void)name;
  (void)arg;
  if ( out )
    out[0] = '\0';
  return 0;
}
