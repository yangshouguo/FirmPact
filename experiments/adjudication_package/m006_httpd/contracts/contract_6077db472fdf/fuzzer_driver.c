/*
 * LLVMFuzzerTestOneInput harness for firmware entry:
 *   measure_uplink_bandwidth(char *dest)  @ 0x4305cc
 *
 * Contract: contract_6077db472fdf
 * Sink: fopen("/var/tmp/bandwidth_result.txt", "r")  (filesystem_path_hook)
 *
 * The entry reads up to 32 bytes from the firmware scratch file
 * /var/tmp/bandwidth_result.txt and strcpy()s the result into the caller's
 * 32-byte stack buffer.  The link-only caller return_measured_uplink_speed
 * (@ 0x42033c) allocates `char dest[32]` on the stack and passes it in.
 *
 * Fuzz delivery: the testcase bytes are written to the worker-RW sandbox copy
 * of the scratch file, so the content consumed by fread/strlen/strcpy is
 * attacker-controlled while the entry's structural pointer argument remains a
 * valid 32-byte stack buffer.  The runner's filesystem sandbox remaps the
 * entry's fopen("/var/tmp/bandwidth_result.txt", "r") onto the same worker-RW
 * path and the runner's sink hook records the fopen observation.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Reconstructed definition (declared in fw_recon.h): one pointer argument,
 * pointer result.  Explicit prototype keeps this translation unit standalone
 * regardless of include-path setup. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_6077db472fdf/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
char *measure_uplink_bandwidth(char *dest);

#define FIRMFUZZ_DEFAULT_RW_ROOT \
  "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_6077db472fdf/fs_workers"
#define FIRMFUZZ_FIXTURE_RELPATH "var/tmp/bandwidth_result.txt"
#define FIRMFUZZ_MAX_FIXTURE_BYTES 4096

/* ------------------------------------------------------------------ */
/* Agent5-generated stdin shim (contract action: implement_and_call).  */
/* ------------------------------------------------------------------ */
static const unsigned char *firmfuzz_stdin_buf = NULL;
static size_t firmfuzz_stdin_size = 0;
static size_t firmfuzz_stdin_cursor = 0;

void set_input(const unsigned char *data, size_t size)
{
  firmfuzz_stdin_buf = data;
  firmfuzz_stdin_size = size;
  firmfuzz_stdin_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  /* Bounded replace: only the latest buffer is tracked. No copy is retained
   * past the current testcase return. */
  firmfuzz_stdin_buf = data;
  firmfuzz_stdin_size = size;
  firmfuzz_stdin_cursor = 0;
}

/* ------------------------------------------------------------------ */
/* Worker-RW sandbox path helpers.                                     */
/* ------------------------------------------------------------------ */

static void firmfuzz_resolve_rw_root(char *out, size_t outsz)
{
  const char *rw = getenv("FIRMFUZZ_FS_RW_BASE");
  if (rw && rw[0] != '\0') {
    snprintf(out, outsz, "%s", rw);
    return;
  }
  const char *wid = getenv("FIRMFUZZ_WORKER_ID");
  if (wid && wid[0] != '\0') {
    snprintf(out, outsz, "%s/%s", FIRMFUZZ_DEFAULT_RW_ROOT, wid);
  } else {
    snprintf(out, outsz, "%s/%ld", FIRMFUZZ_DEFAULT_RW_ROOT, (long)getpid());
  }
}

static void firmfuzz_mkdir_p(const char *path)
{
  char tmp[512];
  size_t len = strlen(path);
  if (len == 0 || len >= sizeof(tmp))
    return;
  memcpy(tmp, path, len + 1);
  for (char *p = tmp + 1; *p != '\0'; p++) {
    if (*p == '/') {
      *p = '\0';
      (void)mkdir(tmp, 0755);
      *p = '/';
    }
  }
  (void)mkdir(tmp, 0755);
}

static void firmfuzz_write_fixture(const char *path,
                                   const unsigned char *data,
                                   size_t size)
{
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0)
    return;
  size_t remaining =
      size > FIRMFUZZ_MAX_FIXTURE_BYTES ? FIRMFUZZ_MAX_FIXTURE_BYTES : size;
  while (remaining > 0) {
    ssize_t w = write(fd, data, remaining);
    if (w <= 0)
      break;
    data += (size_t)w;
    remaining -= (size_t)w;
  }
  close(fd);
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)data, size);
  char rw_root[512];
  char fixture_dir[576];
  char fixture_path[640];

  /* Register the testcase for the stdin shim (no stdin consumers in this
   * entry; retained for the selected stdin_input capability). */
  set_input(data, size);

  firmfuzz_resolve_rw_root(rw_root, sizeof(rw_root));

  snprintf(fixture_dir, sizeof(fixture_dir), "%s/var/tmp", rw_root);
  snprintf(fixture_path, sizeof(fixture_path), "%s/%s",
           rw_root, FIRMFUZZ_FIXTURE_RELPATH);

  /* Create the worker-RW sandbox directory and install this testcase's
   * attacker-controlled content into the runtime scratch file. */
  firmfuzz_mkdir_p(fixture_dir);
  firmfuzz_write_fixture(fixture_path, data, size);

  /* Replay the caller's frame: return_measured_uplink_speed passes a 32-byte
   * stack buffer. */
  char dest[32];
  memset(dest, 0, sizeof(dest));

  (void)measure_uplink_bandwidth(dest);

  /* Do not retain testcase pointers past the return. */
  firmfuzz_stdin_buf = NULL;
  firmfuzz_stdin_size = 0;
  firmfuzz_stdin_cursor = 0;

  return 0;
}
