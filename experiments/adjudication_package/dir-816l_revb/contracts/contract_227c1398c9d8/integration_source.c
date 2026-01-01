/*
 * Source-to-sink reconstruction for contract_227c1398c9d8.
 *   entry_function : sub_4130A4  (0x4130a4)
 *   sink_function  : popen       (0x43aeec)
 *
 * Reconstructed from the IDA decompilation of sub_4130A4 (0x4130A4) and the
 * disassembly exported for the same function (disassembly/4130A4.asm).  The
 * sink, popen at 0x43AEEC, is exported only as ".extern popen" (a libc import
 * with no body), so it is reached through the standard <stdio.h> declaration;
 * no body exists to reconstruct and no fake sink is introduced.
 *
 * sub_413454 (0x413454) is a primary caller of the contract entry and is
 * reconstructed faithfully because its branch reaches the sink path.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * sub_412DA4 and mount are callees reached only from sub_413454's non-entry
 * branch; they are outside the contract's source_to_sink set.  Weak stubs are
 * provided so this translation unit links standalone; a strong definition, if
 * one is linked in, overrides them.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-816l_revb/contracts/contract_227c1398c9d8/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_412DA4(char *a, char *b);
int mount(const char *source, const char *target, const char *fstype, int data);

/* -------------------------------------------------------------------------
 * Contract entry: sub_4130A4
 * Builds four "xmldbc -g /portal/entry:.../..." commands and passes each to
 * popen(); parses the category id into a fixed name, then cleans up the
 * folders response.
 * ------------------------------------------------------------------------- */
int sub_4130A4(const char *a1, char *a2, char *a3, char *a4, char *a5)
{
  FILE *v9;   // $v0
  FILE *v10;  // $s5
  FILE *v11;  // $v0
  FILE *v12;  // $s2
  int v13;    // $v0
  char *v14;  // $a0
  const char *v15; // $a1
  int v16;    // $v0
  int v17;    // $v0
  int v18;    // $v0
  FILE *v19;  // $v0
  FILE *v20;  // $s0
  FILE *v21;  // $v0
  FILE *v22;  // $s0
  int v23;    // $v0
  int v24;    // $a1
  char *v25;  // $v0
  char dest[52]; // [sp+18h] [-130h] BYREF
  char src[52];  // [sp+4Ch] [-FCh] BYREF
  char s[100];   // [sp+80h] [-C8h] BYREF
  char v30[100]; // [sp+E4h] [-64h] BYREF

  sprintf(s, "xmldbc -g /portal/entry:%s/name", a1);
  v9 = sink_hook_popen(s, "r");
  v10 = v9;
  if ( !v9 )
    return -1;
  fscanf(v9, "%s", a2);
  fclose(v10);

  sprintf(s, "xmldbc -g /portal/entry:%s/category", a1);
  v11 = sink_hook_popen(s, "r");
  v12 = v11;
  if ( !v11 )
    return -1;
  fscanf(v11, "%s", a3);

  v13 = strcmp(a3, "2");
  v14 = (char *)a3;
  if ( v13 )
  {
    v16 = strcmp(a3, "3");
    v14 = (char *)a3;
    if ( v16 )
    {
      v17 = strcmp(a3, "4");
      v14 = (char *)a3;
      if ( v17 )
      {
        v18 = strcmp(a3, "5");
        v14 = (char *)a3;
        if ( v18 )
        {
          if ( strcmp(a3, "6") )
          {
            v14 = (char *)a3;
            v15 = "Other";
          }
          else
          {
            v14 = (char *)a3;
            v15 = "TV_Card";
          }
        }
        else
        {
          v15 = "VNC_Info";
        }
      }
      else
      {
        v15 = "Picture";
      }
    }
    else
    {
      v15 = "Video";
    }
  }
  else
  {
    v15 = "Music";
  }
  strcpy(v14, v15);
  fclose(v12);

  sprintf(s, "xmldbc -g /portal/entry:%s/directory", a1);
  v19 = sink_hook_popen(s, "r");
  v20 = v19;
  if ( v19 )
  {
    fscanf(v19, "%s", v30);
    sprintf(a5, "/%s", v30);
    fclose(v20);
  }

  sprintf(s, "xmldbc -g /portal/entry:%s/folders", a1);
  v21 = sink_hook_popen(s, "r");
  v22 = v21;
  if ( !v21 )
    return -1;
  fgets(src, 50, v21);

  v23 = 0;
  while ( 1 )
  {
    v24 = src[v23++];
    if ( v24 == 10 )
      break;
    if ( v23 == 50 )
      goto LABEL_21;
  }
  src[v23 - 1] = 0;

LABEL_21:
  strcpy(dest, src);
  v25 = strchr(dest, 47);
  if ( v25 )
    strcpy(a4, v25 + 1);
  else
    *a4 = 0;
  fclose(v22);
  return 0;
}

/* -------------------------------------------------------------------------
 * Primary caller of the entry (link-only, but reconstructed faithfully since
 * its enabled-entry branch drives sub_4130A4 and therefore the sink).
 * ------------------------------------------------------------------------- */
int sub_413454(int a1)
{
  int v2;         // $s1
  FILE *v3;       // $v0
  int v4;         // $s0
  char s[8];      // [sp+20h] [-210h] BYREF
  char v7;        // [sp+28h] [-208h] BYREF
  char nptr[52];  // [sp+5Ch] [-1D4h] BYREF
  char v9[100];   // [sp+90h] [-1A0h] BYREF
  char v10[100];  // [sp+F4h] [-13Ch] BYREF
  char v11;       // [sp+158h] [-D8h] BYREF
  char v12;       // [sp+1BCh] [-74h] BYREF
  char *command;  // [sp+220h] [-10h]
  char *v14;      // [sp+224h] [-Ch]
  char *v15;      // [sp+228h] [-8h]

  if ( a1 )
  {
    sink_hook_system("mkdir -p /var/tmp/storage/Other");
    sink_hook_system("mkdir -p /var/tmp/storage/Music");
    sink_hook_system("mkdir -p /var/tmp/storage/Video");
    sink_hook_system("mkdir -p /var/tmp/storage/Picture");
    sink_hook_system("mkdir -p /var/tmp/storage/VNC_Info");
    sink_hook_system("mkdir -p /var/tmp/storage/TV_Card");
  }
  command = &v7;
  v2 = 0;
  v14 = &v11;
  v15 = &v12;
  do
  {
    sprintf(s, "%c", v2 + 49);
    sprintf(command, "xmldbc -g /portal/entry:%c/enable", v2 + 49);
    v3 = sink_hook_popen(command, "r");
    v4 = (int)v3;
    if ( !v3 )
      return -1;
    fscanf(v3, "%s", nptr);
    if ( atoi(nptr) == 1 )
    {
      if ( sub_4130A4(s, v9, v10, v14, v15) )
      {
        puts("ok ");
        close(v4);
        return -1;
      }
      if ( a1 )
        mount(v9, v10, v14, (int)v15);
      else
        sub_412DA4(v9, v10);
      v11 = 0;
      strcpy(nptr, "0");
      close(v4);
      ++v2;
    }
    else
    {
      ++v2;
    }
  }
  while ( v2 != 9 );
  puts("ok ");
  return 0;
}

/* Out-of-scope link stubs (see note above). */
__attribute__((weak)) int sub_412DA4(char *a, char *b)
{
  (void)a;
  (void)b;
  return 0;
}

__attribute__((weak)) int mount(const char *source, const char *target,
                                const char *fstype, int data)
{
  (void)source;
  (void)target;
  (void)fstype;
  (void)data;
  return 0;
}
