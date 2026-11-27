/*
 * LLVMFuzzerTestOneInput driver for contract_bf48cee76e74
 * entry:   sub_4103D4   (0x4103d4)
 * sink:    system       (0x43c124)  -> command_injection
 * style:   argc_argv    (entry_binding.invocation = "sub_4103D4(argc, argv);")
 *
 * The reconstructed entry has signature
 *     int sub_4103D4(const char *a1, const char *a2);
 * and the runner's entry_binding prescribes the standard argc/argv invocation.
 * MIPS o32 ABI: argc lands in $a0 (typed const char *a1 by the reconstruction)
 * and argv lands in $a1 (typed const char *a2). We keep the reconstructed
 * prototype and pass the values at full pointer width so the call matches the
 * prescribed invocation exactly.
 *
 * The reconstruction also consumes socket-like input through
 * usock_recv_timed -> sub_419A7C -> recv/recvfrom. The runner rewrites those
 * callsites to the Agent5-generated usock_recv shim, which is fed by set_input.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Reconstructed entry (defined in reconstruction.c). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_bf48cee76e74/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4103D4(const char *a1, const char *a2);

/* ------------------------------------------------------------------ */
/* Agent5 socket-input shims                                           */
/*   set_input : implement_and_call -> stores testcase, resets cursor  */
/*   usock_recv: implement          -> drains testcase cursor          */
/* ------------------------------------------------------------------ */
static const unsigned char *firmfuzz_input;
static size_t firmfuzz_input_size;
static size_t firmfuzz_input_cursor;

void set_input(const unsigned char *data, size_t size)
{
  firmfuzz_input = data;
  firmfuzz_input_size = size;
  firmfuzz_input_cursor = 0;
}

int usock_recv(int fd, void *buf, int len, int flags)
{
  size_t avail;
  size_t n;

  (void)fd;
  (void)flags;

  if (firmfuzz_input == NULL || firmfuzz_input_cursor >= firmfuzz_input_size)
    return 0; /* EOF */

  avail = firmfuzz_input_size - firmfuzz_input_cursor;
  n = (len > 0 && (size_t)len < avail) ? (size_t)len : avail;
  if (n == 0)
    return 0;

  memcpy(buf, firmfuzz_input + firmfuzz_input_cursor, n);
  firmfuzz_input_cursor += n;
  return (int)n;
}

/* ------------------------------------------------------------------ */
/* Bounded argv construction from testcase bytes                       */
/* ------------------------------------------------------------------ */
#define FIRMFUZZ_MAX_ARGS 64
#define FIRMFUZZ_ARGBUF_SZ 4096

static char firmfuzz_argbuf[FIRMFUZZ_ARGBUF_SZ];
static char *firmfuzz_argv[FIRMFUZZ_MAX_ARGS + 1];

static int firmfuzz_build_argv(const unsigned char *data, size_t size)
{
  size_t copy;
  size_t i;
  int argc = 0;

  copy = (size > FIRMFUZZ_ARGBUF_SZ - 1) ? (FIRMFUZZ_ARGBUF_SZ - 1) : size;
  memcpy(firmfuzz_argbuf, data, copy);
  firmfuzz_argbuf[copy] = '\0';

  i = 0;
  while (i < copy && argc < FIRMFUZZ_MAX_ARGS) {
    /* Skip separators: whitespace and NUL. */
    while (i < copy &&
           (firmfuzz_argbuf[i] == ' ' || firmfuzz_argbuf[i] == '\t' ||
            firmfuzz_argbuf[i] == '\n' || firmfuzz_argbuf[i] == '\r' ||
            firmfuzz_argbuf[i] == '\0'))
      i++;
    if (i >= copy)
      break;

    firmfuzz_argv[argc++] = &firmfuzz_argbuf[i];

    while (i < copy &&
           firmfuzz_argbuf[i] != ' ' && firmfuzz_argbuf[i] != '\t' &&
           firmfuzz_argbuf[i] != '\n' && firmfuzz_argbuf[i] != '\r' &&
           firmfuzz_argbuf[i] != '\0')
      i++;

    if (i < copy && firmfuzz_argbuf[i] != '\0') {
      firmfuzz_argbuf[i] = '\0';
      i++;
    }
  }
  firmfuzz_argv[argc] = NULL;
  return argc;
}

/* ------------------------------------------------------------------ */
/* libFuzzer entry                                                     */
/* ------------------------------------------------------------------ */


#ifndef FIRMFUZZ_FS_SANDBOX_HELPER
#define FIRMFUZZ_FS_SANDBOX_HELPER
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *firmfuzz_fs_worker_id(void) {
    const char *worker = getenv("FIRMFUZZ_WORKER_ID");
    static char fallback_worker[32];
    if (worker && worker[0])
        return worker;
    snprintf(fallback_worker, sizeof(fallback_worker), "%ld", (long)getpid());
    return fallback_worker;
}

static const char *firmfuzz_fs_rw_base(void) {
    const char *base = getenv("FIRMFUZZ_FS_RW_BASE");
    return (base && base[0]) ? base : "fs_workers";
}

static const char *firmfuzz_fs_ro_base(void) {
    const char *base = getenv("FIRMFUZZ_FS_RO_BASE");
    return (base && base[0]) ? base : "fs_ro";
}

static int fs_mode_is_write(const char *mode) {
    return mode && (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+'));
}

static const char *firmfuzz_fs_map_path(const char *firmware_path,
                                        const char *mode,
                                        char *mapped,
                                        size_t mapped_size) {
    const char *write_base = firmfuzz_fs_rw_base();
    const char *read_base = firmfuzz_fs_ro_base();
    const char *base = fs_mode_is_write(mode) ? write_base : read_base;
    const char *path = firmware_path ? firmware_path : "";
    snprintf(mapped, mapped_size, "%s%s%s",
             base,
             (path[0] == '/') ? "" : "/",
             path);
    return mapped;
}

static void firmfuzz_fs_init_sandbox(void) {
    char mapped[4096];
    (void)firmfuzz_fs_worker_id();
    (void)firmfuzz_fs_map_path("/__firmfuzz_probe__", "r", mapped, sizeof(mapped));
    (void)firmfuzz_fs_map_path("/__firmfuzz_probe__", "w", mapped, sizeof(mapped));
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  int argc;

  /* Feed the socket-recv shim with the full testcase buffer. */
  set_input(Data, Size);

  /* Build argc/argv from the same bounded testcase bytes. */
  argc = firmfuzz_build_argv(Data, Size);

  /* Invoke the reconstructed entry per entry_binding.invocation. */
  sub_4103D4((const char *)(uintptr_t)argc, (const char *)firmfuzz_argv);

  return 0;
}
