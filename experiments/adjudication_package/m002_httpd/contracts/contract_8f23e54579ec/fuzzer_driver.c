/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry: sub_419DC0
 * Contract: contract_8f23e54579ec
 *
 * Entry prototype (reconstructed, defined in reconstruction.c):
 *   ssize_t sub_419DC0(void *buf, size_t nbytes, const char *a3, ...);
 *
 * Sink: open() on the path string built by vsnprintf(s, 256, a3, ...).
 *
 * The reconstructed caller sub_419EB8 supplies:
 *   buf    = char nptr[36]
 *   nbytes = 0x20 (32)
 *   fmt    = "%ssession:%d/user/ac_auth"
 *   %s     = "/var/proc/web/" (base path prefix)
 *   %d     = attacker-influenced session id
 *
 * Seed ABI (raw testcase -> entry arguments):
 *   bytes[0..3] : int32 little-endian session id   (the "%d" argument)
 *   bytes[4..N] : base path prefix string           (the "%s" argument)
 *
 * The base prefix is copied verbatim (and NUL-terminated) into the
 * formatted path, so fuzzed bytes reach the open() sink for
 * path_traversal / arbitrary_file_access observation. All variadic
 * arguments are backed by real values, so no format-string UB occurs.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_8f23e54579ec/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
extern ssize_t sub_419DC0(void *buf, size_t nbytes, const char *a3, ...);

/* ---- Agent5-generated stdin byte-stream shim (stdin_input capability) ---- */

#define FIRMFUZZ_STDIN_CAP 65536u

static const unsigned char *g_stdin_data;
static size_t               g_stdin_size;
static size_t               g_stdin_pos;
static unsigned char        g_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t               g_stdin_buf_len;

void set_input(const unsigned char *data, size_t size) {
  g_stdin_data = data;
  g_stdin_size = size;
  g_stdin_pos  = 0;
}

void push_stdin(const unsigned char *data, size_t size) {
  size_t space = FIRMFUZZ_STDIN_CAP - g_stdin_buf_len;
  if (size > space)
    size = space;
  memcpy(g_stdin_buf + g_stdin_buf_len, data, size);
  g_stdin_buf_len += size;
  g_stdin_data = g_stdin_buf;
  g_stdin_size = g_stdin_buf_len;
  g_stdin_pos  = 0;
}

/* ---- libFuzzer entry point ---- */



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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char nptr[36];       /* caller stack buffer (sub_419EB8's nptr) */
  char base[256];      /* bounded, NUL-terminated path prefix */
  int  id = 0;
  size_t base_len;

  set_input(Data, Size);

  memset(nptr, 0, sizeof(nptr));

  /* Seed ABI: [int32 id][path prefix bytes ...] */
  if (Size >= sizeof(id)) {
    memcpy(&id, Data, sizeof(id));
    Data  += sizeof(id);
    Size  -= sizeof(id);
  }

  base_len = Size;
  if (base_len > sizeof(base) - 1u)
    base_len = sizeof(base) - 1u;
  if (base_len > 0)
    memcpy(base, Data, base_len);
  base[base_len] = '\0';

  /* Faithful caller invocation with fixed format string. */
  sub_419DC0(nptr, 0x20u, "%ssession:%d/user/ac_auth", base, id);

  /* Do not retain the testcase pointer across testcases. */
  g_stdin_data = NULL;
  g_stdin_size = 0;
  g_stdin_pos  = 0;

  return 0;
}
