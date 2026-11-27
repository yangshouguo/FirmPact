/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry sub_420660.
 * Contract: contract_8e65f9ee73eb
 *
 * Entry (reconstructed, prototype matches reconstruction.c):
 *   int sub_420660(char *format, const char *a2, int a3)
 *     char s[260];
 *     memset(s, 0, 0x100);
 *     sprintf(s, format, a3);    // attacker-controlled format + single vararg
 *     return sub_41FDF8(s, a2);  // -> xmldbc_set(0, 0, s, a2) -> send() sink
 *
 * Testcase framing (argv-style, NUL-delimited, bounded scans only):
 *   segment 0 -> format string   (default "%d")
 *   segment 1 -> node name (a2)  (default "node")
 *   segment 2 -> integer (a3)    (default 0, parsed via strtol base 0)
 * Each segment is bounded by the next NUL byte or the end of the buffer.
 * Empty segments keep their default so the happy path stays reachable.
 * The reconstruction reads no environment variables, so no env block is
 * parsed and no firmfuzz_setenv/getenv shim is used.
 *
 * stdin shim: set_input/push_stdin are the agent5_generated stdin_input
 * capability. The reconstructed entry consumes no stdin bytes, so the shim
 * only registers the current testcase via a bounded copy and never retains
 * the caller's pointer past the call.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Entry prototype matching reconstruction.c */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_8e65f9ee73eb/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_420660(char *format, const char *a2, int a3);

/* ---- agent5_generated: stdin_input capability ------------------------ */
#define FIRMFUZZ_STDIN_BUF_MAX 65536

static unsigned char g_stdin_buf[FIRMFUZZ_STDIN_BUF_MAX];
static size_t g_stdin_len;
static size_t g_stdin_pos;

void set_input(const unsigned char *data, size_t size)
{
  if (size > FIRMFUZZ_STDIN_BUF_MAX)
    size = FIRMFUZZ_STDIN_BUF_MAX;
  if (data != NULL && size != 0)
    memcpy(g_stdin_buf, data, size);
  g_stdin_len = size;
  g_stdin_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  if (size > FIRMFUZZ_STDIN_BUF_MAX)
    size = FIRMFUZZ_STDIN_BUF_MAX;
  if (data != NULL && size != 0)
    memcpy(g_stdin_buf, data, size);
  g_stdin_len = size;
  g_stdin_pos = 0;
}

/* Copy the next NUL-delimited segment into out (bounded). Returns the new
 * offset: past the terminating NUL, or Size at end-of-buffer. Leaves out
 * untouched (its default preserved) for an empty segment. */
static size_t firmfuzz_next_segment(const unsigned char *Data, size_t Size,
                                    size_t off, char *out, size_t out_cap)
{
  if (off >= Size)
    return off;

  const unsigned char *nul =
      (const unsigned char *)memchr(Data + off, '\0', Size - off);
  size_t raw_len = (nul != NULL) ? (size_t)(nul - (Data + off)) : (Size - off);

  size_t copy_len = raw_len;
  if (copy_len > out_cap - 1)
    copy_len = out_cap - 1;

  if (copy_len != 0)
  {
    memcpy(out, Data + off, copy_len);
    out[copy_len] = '\0';
  }

  if (nul != NULL)
    return off + raw_len + 1;
  return Size;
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
  char format[512];
  char node[512];
  char vbuf[64];
  int value = 0;
  size_t off = 0;

  set_input(Data, Size);

  /* Defaults keep the happy path reachable for empty/partial testcases. */
  memcpy(format, "%d", 3);
  memcpy(node, "node", 5);

  off = firmfuzz_next_segment(Data, Size, off, format, sizeof(format));
  off = firmfuzz_next_segment(Data, Size, off, node, sizeof(node));

  if (off < Size)
  {
    const unsigned char *nul =
        (const unsigned char *)memchr(Data + off, '\0', Size - off);
    size_t len = (nul != NULL) ? (size_t)(nul - (Data + off)) : (Size - off);
    if (len > sizeof(vbuf) - 1)
      len = sizeof(vbuf) - 1;
    if (len != 0)
    {
      memcpy(vbuf, Data + off, len);
      vbuf[len] = '\0';
      value = (int)strtol(vbuf, NULL, 0);
    }
  }

  sub_420660(format, node, value);

  /* Drop any retained view of the testcase buffer. */
  g_stdin_len = 0;
  g_stdin_pos = 0;

  return 0;
}
