/*
 * libFuzzer driver for reconstructed entry sub_4205BC (0x4205bc)
 * contract_9a427fe45ca1
 *
 * Entry prototype (reconstructed):
 *   int sub_4205BC(char *format, const char *a2, int a3, int a4);
 *
 * Chain: sub_4205BC -> sub_41FDF8 -> { sub_41E574, xmldbc_set }
 *        -> sub_41CBDC -> sub_41CB38 -> send   (effective sink: send)
 *
 * Seed ABI (bounded argv-style, NUL-separated tokens in Data):
 *   token[0] -> format  (attacker-controlled sprintf format string)
 *   token[1] -> a2      (value string; reaches the send payload via "%s %s")
 *   token[2] -> a3      (int, decimal/hex parsed via strtol base 0)
 *   token[3] -> a4      (int, decimal/hex parsed via strtol base 0)
 *   Extra tokens are ignored; missing tokens default to "" / 0.
 *   If Data contains no NUL byte, the whole buffer is used as the format
 *   string (which also lets the fuzzer reach sprintf buffer overflow on
 *   the entry's 256-byte stack buffer).
 *
 * The runner injects the filesystem sandbox (FIRMFUZZ_FS_RO_BASE /
 * FIRMFUZZ_FS_RW_BASE / FIRMFUZZ_WORKER_ID) and rewrites the connect/printf/
 * send sink callsites. This driver performs no environment mutation and adds
 * no direct host sink execution.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_9a427fe45ca1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4205BC(char *format, const char *a2, int a3, int a4);

/*
 * stdin byte-stream shim (runtime-api contract: agent5_generated_apis,
 * action "implement_and_call"). No reconstructed function in this source
 * reads stdin, but the contract requires these entry points; they are
 * implemented here and set_input is called once per testcase.
 */
static const unsigned char *g_stdin_buf;
static size_t g_stdin_size;
static size_t g_stdin_off;

void set_input(const unsigned char *data, size_t size)
{
  g_stdin_buf = data;
  g_stdin_size = size;
  g_stdin_off = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  g_stdin_buf = data;
  g_stdin_size = size;
  g_stdin_off = 0;
}

#define FMT_CAP 1024u
#define A2_CAP  1024u

static char g_fmt[FMT_CAP + 1];
static char g_a2[A2_CAP + 1];
static int  g_a3;
static int  g_a4;

static void copy_nul(char *dst, size_t cap, const unsigned char *src, size_t n)
{
  size_t c = n < cap ? n : cap;
  if (c != 0)
    memcpy(dst, src, c);
  dst[c] = '\0';
}

static void build_args(const unsigned char *data, size_t size)
{
  const unsigned char *strs[4];
  size_t lens[4];
  int n = 0;
  size_t off = 0;

  while (n < 4 && off < size) {
    const unsigned char *nul =
        (const unsigned char *)memchr(data + off, '\0', size - off);
    strs[n] = data + off;
    if (nul == NULL) {
      lens[n] = size - off;
      n++;
      break;
    }
    lens[n] = (size_t)(nul - (data + off));
    n++;
    off = (size_t)(nul - data) + 1;
  }

  if (n >= 1)
    copy_nul(g_fmt, FMT_CAP, strs[0], lens[0]);
  else
    g_fmt[0] = '\0';

  g_a2[0] = '\0';
  g_a3 = 0;
  g_a4 = 0;

  if (n >= 2)
    copy_nul(g_a2, A2_CAP, strs[1], lens[1]);
  if (n >= 3) {
    char t[32];
    copy_nul(t, sizeof(t) - 1, strs[2], lens[2]);
    g_a3 = (int)strtol(t, NULL, 0);
  }
  if (n >= 4) {
    char t[32];
    copy_nul(t, sizeof(t) - 1, strs[3], lens[3]);
    g_a4 = (int)strtol(t, NULL, 0);
  }
}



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
  build_args(Data, Size);

  /* Feed the stdin shim so any reconstructed stdin consumer sees the bytes. */
  set_input(Data, Size);

  sub_4205BC(g_fmt, g_a2, g_a3, g_a4);

  /* Do not retain testcase pointers across calls. */
  g_stdin_buf = NULL;
  g_stdin_size = 0;
  g_stdin_off = 0;
  return 0;
}
