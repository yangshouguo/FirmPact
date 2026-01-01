/*
 * Reconstruction for contract contract_499bdd0785fe
 * Entry : sub_4FEAB0 (0x4FEAB0)
 * Sink  : sprintf    (0x5E6E28, imported libc routine - .extern in the image)
 *
 * Source-to-sink path:
 *   sub_4FEAB0 dumps /proc/net/arp to /tmp/arp, then parses each ARP table
 *   line with sscanf into v24 (first field) and friends.  The parsed fields
 *   feed the sink callsite:
 *
 *       sprintf(v42, "arping -q -w %d -f -I br0 %s", v9, v24);
 *
 *   where v42 aliases v30 (the command buffer) and v24 is the tainted ARP
 *   field.  The formatted command is handed to the pthread worker
 *   sub_4FEF50 via v21[0]/v42.
 *
 * The libc sink sprintf is imported (.extern sprintf) and therefore resolved
 * through <stdio.h> rather than redefined here.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

/* Mutex serialising construction/consumption of the arping command buffer
 * (0x5C0D04). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_499bdd0785fe/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
pthread_mutex_t unk_5C0D04;

/* Worker routine installed with pthread_create (0x4FEF50).
 *
 * Receives v21 = { v30 (command buffer), v23 (raw ARP line), v7 (output
 * stream) }.  It unlocks the serialising mutex (the creator holds it on
 * success), runs the arping command and, on success, appends the raw ARP
 * line to /tmp/OnlineArptmp under the mutex. */
void *sub_4FEF50(void *arg)
{
  int *a1 = (int *)arg;   /* _DWORD* : { command, line, FILE* } */
  int v2;                 /* $s2 : a1[2] = /tmp/OnlineArptmp stream */
  char v3[200];           /* [sp+18h] : copy of the arping command */
  char v4[204];           /* [sp+E0h] : copy of the raw ARP line   */

  v2 = a1[2];
  memcpy(v3, (void *)(long)a1[0], sizeof(v3));
  memcpy(v4, (void *)(long)a1[1], 200);
  pthread_mutex_unlock(&unk_5C0D04);
  if ( (sink_hook_system(v3) & 0xFF00) == 0 )
  {
    pthread_mutex_lock(&unk_5C0D04);
    fputs(v4, (FILE *)(long)v2);
    pthread_mutex_unlock(&unk_5C0D04);
  }
  pthread_exit(0);
  return 0;
}

int sub_4FEAB0(int *a1)
{
  int v2;                 /* $s1      : *a1, selects the arping -w timeout */
  FILE *result;           /* $v0      : fopen("/tmp/arp","r") result       */
  FILE *v4;               /* $s3      : /tmp/arp input stream              */
  FILE *v6;               /* $v0      : fopen("/tmp/OnlineArptmp","w")     */
  FILE *v7;               /* $s4      : /tmp/OnlineArptmp output stream    */
  int v8;                 /* $s2      : threads successfully created       */
  int v9;                 /* $a2      : arping timeout (3 or 8)            */
  int *v10;
  int v11;
  int *v12;
  int v13;
  int v14;
  int v16;
  void *v20;              /* [sp+28h] : pthread_join status out-param      */
  void *v21[3];           /* [sp+2Ch] : pthread_create argument block      */
  char v22[200];          /* [sp+38h] : fgets line buffer                  */
  char v23[200];          /* [sp+100h]                                     */
  char v24[200];          /* [sp+1C8h] : first ARP field (tainted source)  */
  char v25[200];          /* [sp+290h]                                     */
  char v26[200];          /* [sp+358h]                                     */
  char v27[200];          /* [sp+420h]                                     */
  char v28[200];          /* [sp+4E8h]                                     */
  char v29[200];          /* [sp+5B0h]                                     */
  char v30[200];          /* [sp+678h] : command buffer                    */
  char v31[1024];         /* [sp+740h] : pthread_t table                   */
  char *v32;
  char *v33;
  char *v34;
  char *v35;
  char *v36;
  char *v37;
  char *v38;
  char *v39;
  char *v40;
  char *v41;
  char *v42;
  char *v43;
  char *v44;

  memset(v22, 0, sizeof(v22));
  memset(v23, 0, sizeof(v23));
  memset(v24, 0, sizeof(v24));
  v32 = v25;
  memset(v25, 0, sizeof(v25));
  v33 = v26;
  memset(v26, 0, sizeof(v26));
  v34 = v27;
  memset(v27, 0, sizeof(v27));
  v35 = v28;
  memset(v28, 0, sizeof(v28));
  v36 = v29;
  memset(v29, 0, sizeof(v29));
  memset(v30, 0, sizeof(v30));
  memset(v31, 0, 1020);

  v2 = *a1;

  sprintf(v30, "cat %s > %s ", "/proc/net/arp", "/tmp/arp");
  sink_hook_system(v30);

  result = fopen("/tmp/arp", "r");
  v4 = result;
  if ( result )
  {
    v6 = fopen("/tmp/OnlineArptmp", "w");
    v7 = v6;
    if ( v6 )
    {
      v21[0] = v30;
      v21[1] = v23;
      v21[2] = v6;

      fgets(v22, 200, v4);
      fputs(v22, v7);

      v42 = v30;
      v43 = v23;
      v37 = v33;
      v44 = v31;
      v38 = v34;
      v8 = 0;
      v39 = v32;
      v40 = v35;
      v41 = v36;

      while ( fgets(v22, 200, v4)
           && sscanf(v22, "%s %s %s %100s %100s %100s\n",
                     v24, v37, v38, v39, v40, v41) >= 4 )
      {
        pthread_mutex_lock(&unk_5C0D04);
        v9 = 3;
        if ( !v2 )
          v9 = 8;
        sprintf(v42, "arping -q -w %d -f -I br0 %s", v9, v24);
        memcpy(v43, v22, 200);
        if ( pthread_create((pthread_t *)&v44[4 * v8], 0, sub_4FEF50, v21) )
          pthread_mutex_unlock(&unk_5C0D04);
        else
          ++v8;
      }

      if ( v2 )
      {
        v12 = (int *)v31;
        v13 = 0;
        while ( v13++ < v8 )
        {
          v14 = *v12++;
          pthread_join((pthread_t)(long)v14, &v20);
        }
      }
      else
      {
        v10 = (int *)v31;
        v11 = 0;
        while ( v11++ < v8 )
        {
          v16 = *v10++;
          pthread_join((pthread_t)(long)v16, &v20);
        }
      }

      fclose(v7);
      fclose(v4);
      return sink_hook_system("cat /tmp/OnlineArptmp > /tmp/OnlineArp");
    }
    else
    {
      return fclose(v4);
    }
  }
  return (int)(long)result;
}
