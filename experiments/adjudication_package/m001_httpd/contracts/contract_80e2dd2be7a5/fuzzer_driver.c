/*
 * file_md5_des_fuzzer.c
 *
 * State-aware libFuzzer driver for the reconstructed entry:
 *     int file_md5_des(const char *a1, const char *a2, int a3)
 *
 *   a1 = input path  -> open(a1, O_RDONLY) -> read
 *   a2 = output path -> open(a2, O_CREAT|O_TRUNC|O_RDWR) -> write
 *   a3 = mode        -> 0 = decrypt/verify, 1 = encrypt (md5 + des)
 *
 * The observed sink is open(). The vulnerability class is path_traversal /
 * arbitrary_file_access, so both path arguments (a1 and a2) are driven
 * directly from testcase bytes.
 *
 * ------------------------------------------------------------------
 * Seed ABI (explicit, bounded):
 *   byte 0            : mode byte (bit 0 -> a3)
 *   bytes 1 ..        : NUL-terminated input path
 *                       (default "/tmp/model.conf" when empty)
 *   next bytes        : NUL-terminated output path
 *                       (default "/tmp/dec-model.conf" when empty)
 *   remaining bytes   : input file content, written into the worker-RW
 *                       input fixture /tmp/model.conf
 * ------------------------------------------------------------------
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>

#include "reconstruction.h"

/* ------------------------------------------------------------------ */
/* Agent5-generated stdin byte-stream shim (implement_and_call).       */
/* The reconstructed slice reads its payload from a file rather than   */
/* fd 0, so these are kept minimal; set_input() registers the current  */
/* testcase buffer and resets the read cursor.                         */
/* ------------------------------------------------------------------ */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_80e2dd2be7a5/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
static const unsigned char *g_input_data;
static size_t g_input_size;
static size_t g_input_cursor;

void set_input(const unsigned char *data, size_t size)
{
  g_input_data = data;
  g_input_size = size;
  g_input_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  /* Replace stdin bytes; reconstructed stdin consumers copy bounded. */
  g_input_data = data;
  g_input_size = size;
  g_input_cursor = 0;
}

/* ------------------------------------------------------------------ */
/* Filesystem sandbox helpers (worker RW root + raw syscall I/O).      */
/* Writes always resolve to the worker RW root; no host sink symbol is */
/* invoked directly, so the runner's sink hook rewrite stays clean.    */
/* ------------------------------------------------------------------ */
#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

#define FW_O_WRONLY 1
#define FW_O_CREAT  0x40
#define FW_O_TRUNC  0x200

static void fw_worker_rw_root(char *buf, size_t cap)
{
  const char *base = getenv("FIRMFUZZ_FS_RW_BASE");
  const char *wid  = getenv("FIRMFUZZ_WORKER_ID");

  if (!base || !*base)
    base = "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_80e2dd2be7a5/fs_workers";

  if (wid && *wid)
    snprintf(buf, cap, "%s/%s", base, wid);
  else
    snprintf(buf, cap, "%s/%ld", base, (long)getpid());
}

static void fw_mkdir_p(const char *path)
{
  (void)syscall(SYS_mkdir, path, 0777);
}

static void fw_unlink_quiet(const char *path)
{
  (void)syscall(SYS_unlink, path);
}

static int fw_write_file(const char *path, const unsigned char *data, size_t len)
{
  long fd;

#ifdef SYS_openat
  fd = syscall(SYS_openat, AT_FDCWD, path,
               FW_O_WRONLY | FW_O_CREAT | FW_O_TRUNC, 0644);
#else
  fd = syscall(SYS_open, path, FW_O_WRONLY | FW_O_CREAT | FW_O_TRUNC, 0644);
#endif
  if (fd < 0)
    return -1;

  size_t off = 0;
  while (off < len)
  {
    long n = syscall(SYS_write, fd, data + off, len - off);
    if (n <= 0)
      break;
    off += (size_t)n;
  }

  (void)syscall(SYS_close, fd);
  return 0;
}

/* Extract a bounded NUL-terminated string from data[start..size).      */
/* *next advances to the byte after the terminating NUL (or to size).   */
static size_t fw_extract(char *dst, size_t cap, const unsigned char *data,
                         size_t size, size_t start, size_t *next)
{
  if (start >= size)
  {
    if (cap > 0)
      dst[0] = '\0';
    if (next)
      *next = size;
    return 0;
  }

  const unsigned char *nul =
      (const unsigned char *)memchr(data + start, '\0', size - start);

  size_t len;
  if (nul)
  {
    len = (size_t)(nul - (data + start));
    if (next)
      *next = start + len + 1;
  }
  else
  {
    len = size - start;
    if (next)
      *next = size;
  }

  if (cap == 0)
    return len;
  if (len >= cap)
    len = cap - 1;
  memcpy(dst, data + start, len);
  dst[len] = '\0';
  return len;
}

/* ------------------------------------------------------------------ */
/* libFuzzer entry point.                                              */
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
  set_input(Data, Size);

  if (Size == 0)
  {
    g_input_data = NULL;
    g_input_size = 0;
    g_input_cursor = 0;
    return 0;
  }

  /* --- seed ABI parsing (bounded) --- */
  int mode = (int)(Data[0] & 1u);

  char in_path[256];
  char out_path[256];
  size_t off = 1;

  size_t in_len  = fw_extract(in_path,  sizeof(in_path),  Data, Size, off, &off);
  size_t out_len = fw_extract(out_path, sizeof(out_path), Data, Size, off, &off);

  const unsigned char *content = Data + off;
  size_t content_len = Size - off;

  /* Firmware defaults when the fuzzer leaves a path empty. */
  if (in_len == 0)
    memcpy(in_path, "/tmp/model.conf", sizeof("/tmp/model.conf"));
  if (out_len == 0)
    memcpy(out_path, "/tmp/dec-model.conf", sizeof("/tmp/dec-model.conf"));

  /* --- worker-RW filesystem sandbox root --- */
  char rw_root[1024];
  fw_worker_rw_root(rw_root, sizeof(rw_root));

  char tmpdir[1200];
  char in_fixture[1300];
  char out_fixture[1300];

  snprintf(tmpdir, sizeof(tmpdir), "%s/tmp", rw_root);
  snprintf(in_fixture, sizeof(in_fixture), "%s/tmp/model.conf", rw_root);
  snprintf(out_fixture, sizeof(out_fixture), "%s/tmp/dec-model.conf", rw_root);

  fw_mkdir_p(rw_root);
  fw_mkdir_p(tmpdir);

  /* reset mutable worker state before each testcase */
  fw_unlink_quiet(in_fixture);
  fw_unlink_quiet(out_fixture);

  /* deliver fuzzed content through the input fixture */
  (void)fw_write_file(in_fixture, content, content_len);

  /* invoke reconstructed entry with fuzzed path arguments */
  (void)file_md5_des(in_path, out_path, mode);

  /* do not retain testcase pointers past return */
  g_input_data = NULL;
  g_input_size = 0;
  g_input_cursor = 0;

  return 0;
}
