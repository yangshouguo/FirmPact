/*
 * libFuzzer driver for entry sub_4FEAB0 (contract_499bdd0785fe).
 *
 * Entry binding (single_integer): int sub_4FEAB0(int *a1);
 *   - *a1 selects the arping -w timeout (3 vs 8).
 *
 * Tainted data path:
 *   sub_4FEAB0 copies /proc/net/arp -> /tmp/arp, then parses each ARP table
 *   line with sscanf and feeds the first field (v24) into:
 *       sprintf(cmd, "arping -q -w %d -f -I br0 %s", timeout, v24);
 *   The formatted command reaches system() via the pthread worker.
 *   (command_injection: system is the effective sink; sprintf the original)
 *
 * The runner rewrites the target's sink callsites (system/fopen/sprintf) to
 * its hook runtime and blocks host command execution, so we provide the
 * tainted ARP-table content ourselves by writing testcase bytes into the
 * worker-RW runtime override for /tmp/arp.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Reconstructed entry (definition lives in the core source). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_499bdd0785fe/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4FEAB0(int *a1);

/* ---- agent5_generated stdin shim (implement_and_call) ---- */
static const unsigned char *g_stdin_data;
static size_t g_stdin_size;
static size_t g_stdin_cursor;

void set_input(const unsigned char *data, size_t size) {
  g_stdin_data = data;
  g_stdin_size = size;
  g_stdin_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size) {
  /* Replace the pending stdin bytes (bounded-copy semantics). */
  g_stdin_data = data;
  g_stdin_size = size;
  g_stdin_cursor = 0;
}

/* ---- worker-RW filesystem resolution ---- */

#define FIRMFUZZ_DEFAULT_RW_ROOT \
  "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_499bdd0785fe/fs_workers"

static const char *firmfuzz_rw_base(void) {
  const char *base = getenv("FIRMFUZZ_FS_RW_BASE");
  if (base == NULL || base[0] == '\0') {
    return FIRMFUZZ_DEFAULT_RW_ROOT;
  }
  return base;
}

static const char *firmfuzz_worker_id(void) {
  const char *wid = getenv("FIRMFUZZ_WORKER_ID");
  if (wid == NULL || wid[0] == '\0') {
    static char pidbuf[32];
    snprintf(pidbuf, sizeof(pidbuf), "%ld", (long)getpid());
    return pidbuf;
  }
  return wid;
}

static void firmfuzz_mkdir_p(const char *path) {
  char tmp[2048];
  size_t len = strlen(path);
  if (len == 0 || len >= sizeof(tmp)) {
    return;
  }
  memcpy(tmp, path, len + 1);
  char *p = tmp + 1;
  for (; *p != '\0'; ++p) {
    if (*p == '/') {
      *p = '\0';
      (void)mkdir(tmp, 0755);
      *p = '/';
    }
  }
  (void)mkdir(tmp, 0755);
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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  set_input(Data, Size);

  const char *rw = firmfuzz_rw_base();
  const char *wid = firmfuzz_worker_id();

  char worker_root[2048];
  char tmp_dir[2048];
  char arp_path[2048];
  char online_path[2048];

  snprintf(worker_root, sizeof(worker_root), "%s/%s", rw, wid);
  snprintf(tmp_dir, sizeof(tmp_dir), "%s/tmp", worker_root);
  snprintf(arp_path, sizeof(arp_path), "%s/tmp/arp", worker_root);
  snprintf(online_path, sizeof(online_path), "%s/tmp/OnlineArptmp", worker_root);

  firmfuzz_mkdir_p(tmp_dir);

  /* Reset mutable runtime scratch before each testcase. */
  (void)unlink(arp_path);
  (void)unlink(online_path);

  /* Write testcase bytes as the /tmp/arp runtime override so the parsed ARP
   * fields (the tainted command-injection source) are attacker controlled. */
  FILE *fp = fopen(arp_path, "wb");
  if (fp != NULL) {
    if (Size > 0) {
      (void)fwrite(Data, 1, Size, fp);
    }
    (void)fclose(fp);
  }

  /* single_integer entry binding: pass a valid pointer to an int derived
   * from the testcase bytes (never a bare/zeroed address). */
  int selector = 0;
  if (Size >= sizeof(selector)) {
    memcpy(&selector, Data, sizeof(selector));
  } else if (Size > 0) {
    selector = (int)Data[0];
  }
  (void)sub_4FEAB0(&selector);

  /* Do not retain the testcase pointer after return. */
  set_input(NULL, 0);

  return 0;
}
