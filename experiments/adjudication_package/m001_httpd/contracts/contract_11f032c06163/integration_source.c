/*
 * Reconstruction for contract_11f032c06163
 *
 * Path: sub_4FDCC0 (entry) -> system (sink)
 * Taint closure: wlanGetApDevName -> swGetBoardType -> getProductId
 *                                  -> swGetProductId -> getProductId
 * Link-only definition: appGetUtil_getClientsList
 *
 * The entry function builds a shell command string with sprintf and hands it
 * to system().  All control flow, buffer shapes, source propagation, sink
 * argument construction and cleanup paths are preserved from the decompile.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* IDA convenience types, mapped onto the host ABI. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_11f032c06163/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned char _BYTE;
typedef unsigned int _DWORD;

/* Global backing store read by getProductId(). */
int dword_5BC630;

/* ------------------------------------------------------------------ */
/* getProductId  (0x4e80e8)                                            */
/* ------------------------------------------------------------------ */
int getProductId(int a1, int a2, int a3)
{
  (void)a1;
  (void)a2;
  (void)a3;
  return dword_5BC630;
}

/* Forward declarations. */
int swGetProductId(int a1, int a2, int a3);
int swGetBoardType(int a1, int a2, int a3);
const char *wlanGetApDevName(int a1, int a2, int a3);
int sub_4FDCC0(unsigned char *a1, int a2, int a3);
int appGetUtil_getClientsList(_DWORD *a1);

/* ------------------------------------------------------------------ */
/* swGetProductId  (0x471fe8)                                          */
/* ------------------------------------------------------------------ */
int swGetProductId(int a1, int a2, int a3)
{
  return getProductId(a1, a2, a3);
}

/* ------------------------------------------------------------------ */
/* swGetBoardType  (0x472000)                                          */
/* ------------------------------------------------------------------ */
int swGetBoardType(int a1, int a2, int a3)
{
  unsigned int ProductId; /* $v1 */
  int v4 = 0;             /* $a0 */
  unsigned int v5 = 0;    /* $v0 */
  int v6 = 0;             /* $v0 */
  unsigned int v7 = 0;    /* $v0 */
  unsigned int v8 = 0;    /* $v0 */

  ProductId = getProductId(a1, a2, a3);
  if ( ProductId == 138543618 )
    return 1;
  if ( ProductId >= 0x8420203 )
  {
    if ( ProductId < 0x10430004 )
    {
      v4 = 5;
      if ( ProductId >= 0x10430002 )
        return v4;
      if ( ProductId != 139001857 )
      {
        if ( ProductId < 0x8490002 )
        {
          if ( ProductId == 138608897 )
            return 1;
          if ( ProductId >= 0x8430102 )
          {
            if ( ProductId == 138870792 || ProductId == 138936322 )
              return 1;
            v8 = 138739713;
          }
          else
          {
            v8 = 138608642;
            if ( ProductId == 138608641 )
              return 1;
          }
LABEL_51:
          if ( ProductId != v8 )
            return -1;
          return 7;
        }
        if ( ProductId != 155189252 )
        {
          if ( ProductId >= 0x9400005 )
          {
            if ( ProductId != 155254790 && ProductId != 155258881 )
            {
              v7 = 155254789;
              goto LABEL_61;
            }
          }
          else if ( ProductId != 151060484 )
          {
            if ( ProductId == 155189250 )
              return 1;
            v7 = 151060483;
            goto LABEL_61;
          }
        }
        return 4;
      }
      return 1;
    }
    if ( ProductId < 0x30400003 )
    {
      v4 = 6;
      if ( ProductId < 0x30400001 )
      {
        if ( ProductId >= 0x25430003 )
        {
          if ( ProductId - 807403521 >= 2 )
            return -1;
          return 6;
        }
        else
        {
          v4 = 0;
          if ( ProductId < 0x25430001 )
          {
            v4 = 9;
            if ( ProductId != 272826372 )
            {
              if ( ProductId != 272957442 )
                return -1;
              return 5;
            }
          }
        }
      }
      return v4;
    }
    if ( ProductId == 874512387 )
      return 7;
    if ( ProductId >= 0x34200004 )
    {
      if ( ProductId != 905969666 )
      {
        if ( ProductId == (unsigned int)-1876951039 )
          return 7;
        if ( ProductId != 889192450 )
          return -1;
      }
    }
    else if ( ProductId != 857735170 )
    {
      if ( ProductId != 874512386 )
      {
        v5 = 840957954;
LABEL_77:
        if ( ProductId == v5 )
          return 6;
        return -1;
      }
      return 1;
    }
    return 2;
  }
  if ( ProductId == 134545409 )
    return 1;
  if ( ProductId >= 0x8050002 )
  {
    if ( ProductId == 138477832 )
      return 1;
    if ( ProductId < 0x8410109 )
    {
      if ( ProductId == 138477576 )
        return 1;
      if ( ProductId < 0x8410009 )
      {
        if ( ProductId < 0x8100001 )
          return -1;
        v4 = 7;
        if ( ProductId < 0x8100003 )
          return v4;
        v8 = 138412034;
        goto LABEL_51;
      }
      if ( ProductId != 138477577 )
      {
        v6 = ProductId - 138477584 < 3;
LABEL_30:
        if ( !v6 )
          return -1;
        return 7;
      }
      return 3;
    }
    if ( ProductId < 0x8411005 )
    {
      if ( ProductId >= 0x8411003 )
        return 7;
      if ( ProductId != 138477833 )
      {
        v4 = 8;
        if ( ProductId == 138481666 )
          return v4;
        return -1;
      }
      return 3;
    }
    if ( ProductId == 138543107 )
      return 7;
    v7 = 138543106;
    if ( ProductId == 138543361 )
      return 1;
LABEL_61:
    if ( ProductId != v7 )
      return -1;
    return 1;
  }
  if ( ProductId < 0x7410006 )
  {
    v4 = 6;
    if ( ProductId >= 0x7410004 )
      return v4;
    if ( ProductId < 0x7400006 )
    {
      if ( ProductId < 0x7400004 && ProductId != 118489090 && ProductId != 119541762 )
      {
        v5 = 117506050;
        goto LABEL_77;
      }
      return 6;
    }
    v6 = ProductId < 0x7400008;
    goto LABEL_30;
  }
  if ( ProductId == 134283267 )
    return 7;
  if ( ProductId < 0x8010004 )
  {
    v7 = 134283266;
    if ( ProductId == 121831426 )
      return 6;
    goto LABEL_61;
  }
  if ( ProductId == 134348802 )
    return 7;
  if ( ProductId == 134414593 )
    return 1;
  if ( ProductId != 134348801 )
    return -1;
  return 3;
}

/* ------------------------------------------------------------------ */
/* wlanGetApDevName  (0x49ad04)                                        */
/* ------------------------------------------------------------------ */
const char *wlanGetApDevName(int a1, int a2, int a3)
{
  int v3 = 0; /* $a2 */
  int v4 = 0; /* $a1 */
  int v5 = 0; /* $a0 */

  if ( swGetBoardType(a1, a2, a3) == 2 )
  {
    if ( !a1 )
      return "ath1";
  }
  else
  {
    swGetProductId(v5, v4, v3);
    if ( !a1 )
      return "ath0";
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* sub_4FDCC0  (0x4fdcc0)  -- entry function                           */
/* ------------------------------------------------------------------ */
int sub_4FDCC0(unsigned char *a1, int a2, int a3)
{
  const char *ApDevName; /* $v0 */
  char v5;               /* $v0 */
  FILE *v6;              /* $s2 */
  int result;            /* $v0 */
  int v8;                /* $v0 */
  const char *v11;       /* $v0 */
  char v12[60];          /* [sp+28h] [-194h] BYREF */
  char v13[20];          /* [sp+64h] [-158h] BYREF */
  char v14[20];          /* [sp+78h] [-144h] BYREF */
  char v15[100];         /* [sp+8Ch] [-130h] BYREF */
  char v16[204];         /* [sp+F0h] [-CCh] BYREF */

  ApDevName = wlanGetApDevName(0, a2, a3);
  strcpy(v12, ApDevName);
  if ( strchr(v12, 48) )
    v5 = 49;
  else
    v5 = 48;
  v12[3] = v5;
  sprintf(v15, "wlanconfig %s list sta > /tmp/mainStations", v12);
  sink_hook_system(v15);
  usleep(40000);
  v6 = fopen("/tmp/mainStations", "r");
  result = 0;
  if ( v6 )
  {
    sprintf(v14, "%02x:%02x:%02x:%02x:%02x:%02x", *a1, a1[1], a1[2], a1[3], a1[4], a1[5]);
    v14[17] = 0;
    fgets(v16, 200, v6);
    while ( 1 )
    {
      v11 = fgets(v16, 200, v6);
      if ( !v11 )
        break;
      v8 = sscanf(v16, "%s %s %s %s\n", v13, &v12[12], &v12[28], &v12[44]);
      if ( v8 < 2 )
        break;
      v13[17] = 0;
      if ( !strcmp(v14, v13) )
      {
        fclose(v6);
        return 1;
      }
    }
    fclose(v6);
    return 0;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* appGetUtil_getClientsList  (0x4fe698) -- link-only definition.      */
/* Not on the sink dataflow itself; the real caller-side body is not   */
/* required for this bounded path, so a linkable body is provided.     */
/* ------------------------------------------------------------------ */
int appGetUtil_getClientsList(_DWORD *a1)
{
  (void)a1;
  return 0;
}
