/*
 * libFuzzer driver for reconstructed entry sub_41B590 (contract_628d1317fed0).
 *
 * Reconstructed signature:
 *   ssize_t sub_41B590(unsigned int fd, void *buf, size_t nbytes,
 *                      char *format, ...);
 *
 * Sink: vsnprintf (format_string / memory_corruption).
 * The 4th fixed argument `format` is the attacker-controlled format string and
 * is fed directly from fuzz bytes. A spread of writable variadic arguments is
 * supplied so %d / %s / %x / %n specifiers in a fuzzed format resolve to real
 * memory instead of an empty register save area.
 *
 * fd is passed as (unsigned int)-1 so the reconstructed write()/read() path
 * fails fast with EBADF and never blocks; the vsnprintf sink executes before
 * any I/O in the reconstructed body.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_628d1317fed0/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
ssize_t sub_41B590(unsigned int fd, void *buf, size_t nbytes, char *format, ...);

/* ------------------------------------------------------------------ */
/* agent5_generated stdin shims (set_input / push_stdin).              */
/* Pointers are stored per-testcase and dropped before returning.      */
/* ------------------------------------------------------------------ */
static const unsigned char *g_fz_data;
static size_t g_fz_size;
static size_t g_fz_cursor;

void set_input(const unsigned char *data, size_t size)
{
  g_fz_data = data;
  g_fz_size = size;
  g_fz_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  g_fz_data = data;
  g_fz_size = size;
  g_fz_cursor = 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  if (Size == 0)
    return 0;

  set_input(Data, Size);

  /* Attacker-controlled format string: bounded copy + NUL terminator. */
  char fmt[1024];
  size_t flen = (Size < sizeof(fmt) - 1u) ? Size : (sizeof(fmt) - 1u);
  memcpy(fmt, Data, flen);
  fmt[flen] = '\0';

  /* Writable targets for variadic %s and %n specifiers. */
  char outbuf[256];
  char argstr[64];
  int wn[4];

  memset(outbuf, 0, sizeof(outbuf));
  memcpy(argstr, "FUZZARG", sizeof("FUZZARG"));
  wn[0] = 0;
  wn[1] = 0;
  wn[2] = 0;
  wn[3] = 0;

  int a0 = (int)Data[0];
  int a1 = (int)Data[Size - 1];

  /* fd = (unsigned int)-1 -> reconstructed write()/read() return EBADF. */
  ssize_t r = sub_41B590((unsigned int)-1,
                         outbuf,
                         sizeof(outbuf),
                         fmt,
                         a0,          /* int   : %d / %c / %x */
                         argstr,      /* char* : %s */
                         a1,          /* int   : %d / %c / %x */
                         &wn[0],      /* int*  : %n */
                         (int)0x2a,   /* int   : %d */
                         outbuf,      /* char* : %s (NUL-terminated) */
                         &wn[2]);     /* int*  : %n */
  (void)r;

  /* Do not retain pointers to the testcase buffer past this return. */
  g_fz_data = NULL;
  g_fz_size = 0;
  g_fz_cursor = 0;

  return 0;
}
