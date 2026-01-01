/*
 * Reconstruction for contract_8f23e54579ec
 * entry: sub_419DC0 (0x419dc0) -> sink: open
 *
 * Source-to-sink path:
 *   sub_419DC0(buf, nbytes, fmt, ...)
 *     vsnprintf -> s (path string, 256 bytes)
 *     open(s, O_RDONLY)          <-- sink
 *     read(fd, buf, nbytes)
 *     close(fd)
 *
 * sub_419EB8 (0x419eb8) is a caller that supplies the format string
 *   "%ssession:%d/user/ac_auth" with base "/var/proc/web/" and an
 *   attacker-influenced integer id, i.e. the path reaching the sink is
 *   built from "(/var/proc/web/)session:<id>/user/ac_auth".
 *
 * `open` (0x436e38) is an external dynamic-libc import in the firmware
 * (disassembly is exactly `.extern open`); it therefore resolves to the
 * real libc open() via <fcntl.h> and must NOT be replaced by a stub.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>

/* IDA's _DWORD pseudo-type: a 32-bit unsigned machine word. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_8f23e54579ec/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned int _DWORD;

/* ------------------------------------------------------------------ */
/* 0x419dc0 : entry function                                           */
/* ------------------------------------------------------------------ */
/*
 * Opens the file whose path is produced by formatting `a3` with the
 * variadic arguments, then reads up to `nbytes` into `buf`.
 * Returns the number of bytes read, or -1 on any failure.
 */
ssize_t sub_419DC0(void *buf, size_t nbytes, const char *a3, ...)
{
  size_t v5;            /* $s3 : bytes to read */
  int v6;               /* $v0 : fd from open() */
  int v7;               /* $s2 : saved fd */
  ssize_t v8;           /* $s0 : read() result */
  char s[256];          /* [sp+18h] [-10Ch] BYREF : formatted path */
  va_list v11;          /* [sp+118h] [-Ch] */
  va_list arg;          /* [sp+144h] [+20h] BYREF */

  va_start(arg, a3);

  if ( !buf )
    return -1;

  va_copy(v11, arg);

  vsnprintf(s, 0x100u, a3, arg);

  v5 = nbytes;
  memset(buf, 0, nbytes);

  /* sink: open the formatted path read-only */
  v6 = sink_hook_open(s, 0);
  v7 = v6;
  if ( v6 <= 0 )
    return -1;

  v8 = read(v6, buf, v5);

  close(v7);

  /* v11 was va_copy'd above and consumed here by the callee sequence;
     keep the copy alive so the va_list lifetime is preserved. */
  (void)v11;

  return v8;
}

/* ------------------------------------------------------------------ */
/* 0x419eb8 : caller / source producer for the path used by the sink   */
/* ------------------------------------------------------------------ */
/*
 * Reads the device/session id from the request context and returns it
 * as an integer, or -1 when the guard fails or the ac_auth file is
 * empty/unreadable. The path handed to sub_419DC0 is built from
 * "/var/proc/web/" + "session:" + <id> + "/user/ac_auth".
 */
int sub_419EB8(int a1, int a2)
{
  int result;           /* $v0 */
  char nptr[36];        /* [sp+20h] [-24h] BYREF */

  result = -1;

  if ( *(_DWORD *)(*(_DWORD *)(a1 + 2508) + 24) >= *(_DWORD *)(a1 + 2836) )
  {
    if ( sub_419DC0(nptr, 0x20u, "%ssession:%d/user/ac_auth",
                    "/var/proc/web/", a2) <= 0 )
      return -1;
    else
      return atoi(nptr);
  }

  return result;
}
