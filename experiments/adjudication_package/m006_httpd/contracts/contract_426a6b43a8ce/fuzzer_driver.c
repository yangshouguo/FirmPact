/*
 * libFuzzer driver for decompiled entry function: read_ipv6addr @ 0x42AD30
 * contract_426a6b43a8ce
 *
 * Seed ABI (explicit, simple):
 *   testcase bytes = content of the mutable filesystem fixture
 *   "/var/etc/link_local_info" (the "file_or_stdin" input channel).
 *   The driver writes the testcase bytes into the worker-RW fixture path
 *   before invoking the entry, so the reconstructed fgets/strstr/strcat
 *   sink path consumes attacker-controlled lines.
 *
 * Entry invocation (caller-constructed, per entry_state_init @ 0x452c28):
 *   read_ipv6addr(dest, 1, out, 0x2D)
 *     a1 = dest : char[4] interface-name buffer built exactly as sub_452C28
 *                 builds it (nvram_safe_get("wan_eth") == "" -> strcpy(dest, ""))
 *     a2 = 1    : Scope:Global mode
 *     a3 = out  : 45-byte output buffer (caller v13 at frame+0x18)
 *     a4 = 0x2D : 45
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>

/* Entry prototype matching the reconstructed definition
 * (__fastcall is an empty macro on this target). */
char *read_ipv6addr(const char *a1, int a2, char *a3, size_t a4);

/* ------------------------------------------------------------------ */
/* agent5_generated stdin shims (set_input / push_stdin)               */
/* ------------------------------------------------------------------ */
static const unsigned char *g_input_data = NULL;
static size_t g_input_size = 0;

void set_input(const unsigned char *data, size_t size)
{
  g_input_data = data;
  g_input_size = size;
}

void push_stdin(const unsigned char *data, size_t size)
{
  static unsigned char buf[4096];
  size_t n = size > sizeof(buf) ? sizeof(buf) : size;
  if (n)
    memcpy(buf, data, n);
  g_input_data = buf;
  g_input_size = n;
}

/* ------------------------------------------------------------------ */
/* Worker-RW filesystem resolution (filesystem_sandbox_policy)         */
/* ------------------------------------------------------------------ */
static int firmfuzz_worker_id(void)
{
  const char *w = getenv("FIRMFUZZ_WORKER_ID");
  if (w && *w) {
    char *end = NULL;
    long v = strtol(w, &end, 10);
    if (end && end != w)
      return (int)v;
  }
  return (int)getpid();
}

static const char *firmfuzz_rw_base(void)
{
  const char *b = getenv("FIRMFUZZ_FS_RW_BASE");
  if (b && *b)
    return b;
  return "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_426a6b43a8ce/fs_workers";
}

static int firmfuzz_mkdirs(char *path)
{
  char *p;
  for (p = path + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(path, 0777) != 0 && errno != EEXIST) {
        *p = '/';
        return -1;
      }
      *p = '/';
    }
  }
  if (mkdir(path, 0777) != 0 && errno != EEXIST)
    return -1;
  return 0;
}

/* Write the testcase bytes into the mutable fixture in the worker RW root. */
static int firmfuzz_write_fixture(const unsigned char *data, size_t size)
{
  char path[1024];
  char *slash;
  int n;

  n = snprintf(path, sizeof(path), "%s/%d/var/etc/link_local_info",
               firmfuzz_rw_base(), firmfuzz_worker_id());
  if (n < 0 || (size_t)n >= sizeof(path))
    return -1;

  slash = strrchr(path, '/');
  if (!slash)
    return -1;
  *slash = '\0';
  firmfuzz_mkdirs(path);
  *slash = '/';

  {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    size_t off = 0;
    if (fd < 0)
      return -1;
    while (off < size) {
      ssize_t wr = write(fd, data + off, size - off);
      if (wr < 0) {
        if (errno == EINTR)
          continue;
        close(fd);
        return -1;
      }
      if (wr == 0)
        break;
      off += (size_t)wr;
    }
    close(fd);
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* libFuzzer entry point                                               */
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
  char dest[4];
  char out[0x2D]; /* 45 bytes == a4 */

  /* 1. Register the current testcase buffer for reconstructed stdin consumers. */
  set_input(Data, Size);

  /* 2. Deliver the testcase bytes through the "file_or_stdin" channel:
   *    write them into the mutable fixture /var/etc/link_local_info in the
   *    worker RW root (the runner's fopen hook remaps the firmware path to
   *    this same worker-RW location). */
  (void)firmfuzz_write_fixture(Data, Size);

  /* 3. Build the entry arguments exactly as caller sub_452C28 does. */
  memset(dest, 0, sizeof(dest)); /* nvram_safe_get("wan_eth") == "" */
  memset(out, 0, sizeof(out));

  /* 4. Invoke the entry: read_ipv6addr(dest, 1, v13, 0x2D). */
  (void)read_ipv6addr(dest, 1, out, sizeof(out));

  /* 5. Do not retain pointers to the testcase buffer after this call. */
  set_input(NULL, 0);
  return 0;
}
