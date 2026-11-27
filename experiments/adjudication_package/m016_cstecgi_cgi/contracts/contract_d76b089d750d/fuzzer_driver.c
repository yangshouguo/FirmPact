/*
 * libFuzzer harness for reconstructed entry function sub_401B40 (0x401b40).
 *
 * Data-flow surface:
 *   sub_401B40 reads the runtime config file /var/tmp/dapeng/dev_info,
 *   parses it as JSON (cJSON_Parse), then builds an output object whose
 *   "mac" and "SN" fields are looked up with websGetVar(). When a field is
 *   a JSON number, websGetVar() formats it via
 *       sprintf(unk_44EBB0, "%d", ObjectItem->valueint)
 *   which is the modeled sink (format_string / memory_corruption).
 *
 * The config file is the only attacker-controllable external input in the
 * reconstructed body. Per the firmware state model it is runtime scratch
 * state living under the worker RW root, so this driver explicitly writes
 * the raw testcase bytes into that runtime file override before invoking
 * the entry. The runner-injected filesystem sandbox and sink hooks handle
 * path remapping (access/fopen) and system() observation.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Reconstructed entry function. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_d76b089d750d/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_401B40(void);

/* Default worker root from firmware_state_model.filesystem_sandbox_policy. */
#define FIRMFUZZ_DEFAULT_RW_ROOT \
  "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_d76b089d750d/fs_workers"

/* Firmware path of the runtime config file parsed by sub_401B40. */
#define FIRMWARE_CONFIG_PATH "/var/tmp/dapeng/dev_info"

static void mkdir_p(const char *path)
{
  char tmp[1024];
  size_t len = strlen(path);
  size_t i;

  if (len == 0 || len >= sizeof(tmp))
    return;

  memcpy(tmp, path, len + 1);

  for (i = 1; i < len; i++)
  {
    if (tmp[i] == '/')
    {
      tmp[i] = '\0';
      (void)mkdir(tmp, 0755);
      tmp[i] = '/';
    }
  }
  (void)mkdir(tmp, 0755);
}

/*
 * Resolve the worker RW base directory:
 *   1. FIRMFUZZ_FS_RW_BASE when present, else
 *   2. <default_rw_root>/<worker-id> where worker-id comes from
 *      FIRMFUZZ_WORKER_ID or getpid().
 */
static void build_rw_base(char *out, size_t outsz)
{
  const char *rw = getenv("FIRMFUZZ_FS_RW_BASE");
  const char *wid = getenv("FIRMFUZZ_WORKER_ID");

  if (rw && *rw)
  {
    snprintf(out, outsz, "%s", rw);
    return;
  }

  if (!wid || !*wid)
  {
    char wbuf[64];
    snprintf(wbuf, sizeof(wbuf), "%ld", (long)getpid());
    snprintf(out, outsz, "%s/%s", FIRMFUZZ_DEFAULT_RW_ROOT, wbuf);
    return;
  }

  snprintf(out, outsz, "%s/%s", FIRMFUZZ_DEFAULT_RW_ROOT, wid);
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
  char rw_base[1024];
  char dir[1024];
  char path[2048];
  int fd;
  size_t off;

  build_rw_base(rw_base, sizeof(rw_base));

  /* Create the directory tree for the runtime config file. */
  snprintf(dir, sizeof(dir), "%s/var/tmp/dapeng", rw_base);
  mkdir_p(dir);

  snprintf(path, sizeof(path), "%s%s", rw_base, FIRMWARE_CONFIG_PATH);

  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0)
    return 0;

  off = 0;
  while (off < Size)
  {
    ssize_t n = write(fd, Data + off, Size - off);
    if (n <= 0)
      break;
    off += (size_t)n;
  }

  /* NUL-terminate the JSON buffer so cJSON_Parse stays in bounds. */
  {
    const char z = '\0';
    (void)write(fd, &z, 1);
  }

  (void)close(fd);

  sub_401B40();

  return 0;
}
