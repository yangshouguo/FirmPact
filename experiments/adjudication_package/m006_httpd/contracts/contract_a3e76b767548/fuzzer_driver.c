/*
 * libFuzzer driver for reconstructed entry: get_ifconfig_resetting_bytes
 * Contract: contract_a3e76b767548
 * Sink:      fopen (path_traversal / arbitrary_file_access)
 * Secondary: _system -> system (command execution, also hook-rewritten)
 *
 * Entry signature (matches reconstruction): FILE *get_ifconfig_resetting_bytes(void)
 * The entry is no-args. It redirects per-interface ifconfig output into the
 * mutable fixture /var/misc/ifconfig_info.txt and then fopen()s that file to
 * parse RX/TX/collision counters with fgets/sscanf.
 *
 * Firmware state model delivery: the fuzz input arrives as a "file_or_stdin"
 * byte stream (argv_path + stdin channels). This driver:
 *   - stores the testcase buffer via the Agent5 stdin shim (set_input/push_stdin)
 *   - resets the worker-RW mutable fixture each testcase
 *   - installs the testcase bytes as a runtime file override at the worker-RW
 *     /var/misc/ifconfig_info.txt so fgets/sscanf consume fuzzed content
 *   - calls the entry; the runner post-pass rewrites the reconstructed
 *     fopen/system callsites to the shared sink-hook runtime.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Entry prototype (matches the reconstructed definition). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_a3e76b767548/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
FILE *get_ifconfig_resetting_bytes(void);

/* ------------------------------------------------------------------ */
/* Agent5-generated stdin shim (contract capability: stdin_input).     */
/* The reconstructed entry has no direct stdin consumer; these store   */
/* the current testcase for the stdin-input capability ABI.            */
/* ------------------------------------------------------------------ */
static const unsigned char *g_input_data;
static size_t g_input_size;
static size_t g_input_pos;

void set_input(const unsigned char *data, size_t size)
{
  g_input_data = data;
  g_input_size = size;
  g_input_pos = 0;
}

#define FIRMFUZZ_STDIN_BUF_SZ 8192
static unsigned char g_stdin_buf[FIRMFUZZ_STDIN_BUF_SZ];
static size_t g_stdin_len;

void push_stdin(const unsigned char *data, size_t size)
{
  if (size > sizeof(g_stdin_buf))
    size = sizeof(g_stdin_buf);
  if (size > 0)
    memcpy(g_stdin_buf, data, size);
  g_stdin_len = size;
}

/* ------------------------------------------------------------------ */
/* Filesystem sandbox (worker-RW / shared-RO).                         */
/* Writes always resolve under the worker RW root.                     */
/* ------------------------------------------------------------------ */
#define DEFAULT_RW_ROOT "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_a3e76b767548/fs_workers"
#define DEFAULT_RO_ROOT "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_a3e76b767548/fs_ro"

/* Bounded path helpers. All inputs here are driver-owned buffers built with
 * snprintf, never pointers derived from the fuzz Data bytes. */
static void get_worker_id(char *out, size_t outsz)
{
  const char *id = getenv("FIRMFUZZ_WORKER_ID");
  if (id && *id)
    snprintf(out, outsz, "%s", id);
  else
    snprintf(out, outsz, "%ld", (long)getpid());
}

static void rw_base(char *out, size_t outsz)
{
  const char *base = getenv("FIRMFUZZ_FS_RW_BASE");
  char wid[64];
  get_worker_id(wid, sizeof(wid));
  if (!base || !*base)
    base = DEFAULT_RW_ROOT;
  snprintf(out, outsz, "%s/%s", base, wid);
}

static void mkdir_p(const char *path)
{
  char tmp[2048];
  size_t n = strlen(path);
  if (n >= sizeof(tmp))
    return;
  memcpy(tmp, path, n + 1);
  char *p;
  for (p = tmp + 1; *p; ++p) {
    if (*p == '/') {
      *p = '\0';
      mkdir(tmp, 0755);
      *p = '/';
    }
  }
  mkdir(tmp, 0755);
}

/* Resets the mutable worker-RW fixture and installs the testcase bytes as a
 * runtime file override. Only the worker RW copy is touched; shared RO
 * fixtures are never rewritten. */
static void write_fixture_override(const unsigned char *data, size_t size)
{
  char base[1024];
  char dir[2048];
  char path[2048];
  size_t cap = size > 65536 ? 65536 : size;

  rw_base(base, sizeof(base));
  snprintf(dir, sizeof(dir), "%s/var/misc", base);
  mkdir_p(dir);
  snprintf(path, sizeof(path), "%s/var/misc/ifconfig_info.txt", base);

  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0)
    return;

  size_t written = 0;
  while (written < cap) {
    ssize_t w = write(fd, data + written, cap - written);
    if (w < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (w == 0)
      break;
    written += (size_t)w;
  }
  close(fd);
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)data, size);
  /* Store the current testcase for the stdin shim / runner correlation. */
  set_input(data, size);
  push_stdin(data, size);

  /* Per reset_policy (reset_before_each_testcase): reset the mutable
   * worker-RW fixture and install the fuzz bytes as the runtime override. */
  write_fixture_override(data, size);

  /* Drive the entry. fopen/system callsites are rewritten to sink hooks by
   * the deterministic runner post-pass. */
  (void)get_ifconfig_resetting_bytes();

  return 0;
}
