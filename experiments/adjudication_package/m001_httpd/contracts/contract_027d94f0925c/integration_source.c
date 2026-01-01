/*
 * Reconstructed source-to-sink path.
 *
 *   contract : contract_027d94f0925c
 *   entry    : sub_4C9444        @ 0x4c9444
 *   sink     : popen             @ 0x5e6d8c   (libc, $s0/direct source arg)
 *   link     : execFormatCmdPipe @ 0x4c95bc   (caller, link-only)
 *
 * The tainted command string reaches the sink directly: the entry argument
 * (a1) is forwarded, unchanged, as popen()'s first argument.
 */

#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdarg.h>
#include <pthread.h>

/* ---------------------------------------------------------------------------
 * Sink endpoint: libc popen @ 0x5e6d8c.
 * IDA export is a disassembly fallback whose entire body is `.extern popen`;
 * it is the real libc routine and is therefore kept as a declared, reachable
 * call target (prototype supplied by <stdio.h>).
 * ------------------------------------------------------------------------- */

/* errno accessor as used by the firmware (__errno_location). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_027d94f0925c/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
extern int *__errno_location(void);

/* ---------------------------------------------------------------------------
 * Entry function: sub_4C9444 @ 0x4c9444.
 *
 * Control/data flow preserved from the IDA decompile and cross-checked against
 * the MIPS assembly:
 *   - a1 == NULL            -> puts("system cmd is NULL!"); return -1
 *   - popen(a1, "r") == NULL-> perror("popen"); errno/strerror; printf; ret -1
 *   - otherwise             -> fgets/printf drain loop; pclose(status) branch
 * ------------------------------------------------------------------------- */
int sub_4C9444(const char *a1)
{
  int v1;          /* $s0 : pclose status / final return value */
  FILE *v2;        /* $s0 : popen stream handle                */
  int *v3;         /* $v0 : errno location                     */
  char *v4;        /* $v0 : strerror result                    */
  char v6[1024];   /* [sp+18h] [-400h] read buffer             */

  if (a1 != NULL)
  {
    v2 = sink_hook_popen(a1, "r");
    if (v2 != NULL)
    {
      while (fgets(v6, 1024, v2) != NULL)
        printf("%s", v6);

      v1 = pclose(v2);
      if (v1 == -1)
      {
        puts("close popen file pointer fp error!");
      }
      else if (v1 != 0)
      {
        printf("popen res is :%d\n", v1);
      }
    }
    else
    {
      perror("popen");
      v1 = -1;
      v3 = __errno_location();
      v4 = strerror(*v3);
      printf("popen error: %s/n", v4);
    }
  }
  else
  {
    puts("system cmd is NULL!");
    return -1;
  }
  return v1;
}

/* ---------------------------------------------------------------------------
 * Link-only wrapper: execFormatCmdPipe @ 0x4c95bc (a caller of the entry
 * function). Reconstructed from its decompile so the call edge into the
 * source-to-sink path stays intact.
 * ------------------------------------------------------------------------- */
/* ---------------------------------------------------------------------------
 * Name-gated mutex helpers used by execFormatCmdPipe (link-only closure).
 * Reconstructed from the IDA decompiles of tpMutexLockByName @ 0x4c83b8 and
 * tpMutexUnlockByName @ 0x4c8314 so the wrapper's lock/unlock calls link.
 *
 *   off_5ACA80 @ 0x5ACA80 : global pointer to the gate name ("iptables")
 *   unk_5ACA88 @ 0x5ACA88 : global pthread mutex object
 *
 * Both follow the same control flow: NULL name -> -1; NULL gate name -> -1;
 * name prefix mismatch -> -1; otherwise lock/unlock the mutex and return 0.
 * ------------------------------------------------------------------------- */
static const char *off_5ACA80 = "iptables"; /* global gate-name pointer */
static pthread_mutex_t unk_5ACA88;          /* global mutex object      */

int tpMutexLockByName(const char *a1)
{
  size_t v3;

  if (a1 == NULL)
    return -1;
  if (off_5ACA80 == NULL)
    return -1;
  v3 = strlen(off_5ACA80);
  if (strncmp(off_5ACA80, a1, v3) != 0)
    return -1;
  pthread_mutex_lock(&unk_5ACA88);
  return 0;
}

int tpMutexUnlockByName(const char *a1)
{
  size_t v3;

  if (a1 == NULL)
    return -1;
  if (off_5ACA80 == NULL)
    return -1;
  v3 = strlen(off_5ACA80);
  if (strncmp(off_5ACA80, a1, v3) != 0)
    return -1;
  pthread_mutex_unlock(&unk_5ACA88);
  return 0;
}

int execFormatCmdPipe(const char *a1, ...)
{
  int v1;                 /* $s1 : return value of sub_4C9444 */
  char v3[4104];          /* [sp+1Ch] [-1008h] formatted command buffer */
  va_list va;             /* [sp+1034h] [+10h] variadic cursor */

  va_start(va, a1);
  vsprintf(v3, a1, va);
  tpMutexLockByName(v3);
  v1 = sub_4C9444(v3);
  tpMutexUnlockByName(v3);
  va_end(va);
  return v1;
}
