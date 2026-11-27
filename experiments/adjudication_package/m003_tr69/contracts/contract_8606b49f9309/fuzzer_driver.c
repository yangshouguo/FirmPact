/*
 * libFuzzer driver for reconstructed entry sub_4D8F2C
 * contract_8606b49f9309
 *
 * Entry style (runtime_api_contract.entry_binding):
 *   prototype : int sub_4D8F2C(void);
 *   invocation: sub_4D8F2C();
 *   style     : noargs
 *
 * Input channels (firmware_state_model): argv_path + stdin
 *   semantic_role: file_or_stdin, fuzz_source: true
 * The entry reads the firmware file /proc/net/arp. The driver stages the
 * testcase bytes as that file's content through the worker-RW filesystem
 * override (mutable worker state), and also stages the same bytes on the
 * stdin shim so both declared input channels are fed.
 *
 * Runtime API policy (runtime_api_contract):
 *   - implement_and_call (agent5_generated): set_input, push_stdin
 *   - runner_injected (do NOT implement/call): firmfuzz_set_current_input
 *   - forbidden: firmfuzz_getenv, firmfuzz_setenv, firmfuzz_unsetenv, ... (not used)
 *
 * Sink observation is delegated to the runner's deterministic hook/enforcement
 * pass; this driver does not emit static sink observations.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Entry prototype (matches reconstruction.c `int sub_4D8F2C(void)`). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_8606b49f9309/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4D8F2C(void);

/* ------------------------------------------------------------------ */
/* agent5_generated stdin shim (bounded copies, no retained pointers)  */
/* ------------------------------------------------------------------ */
#define FIRMFUZZ_STDIN_CAP (1u << 20) /* 1 MiB */

static unsigned char firmfuzz_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t        firmfuzz_stdin_len;
static size_t        firmfuzz_stdin_pos;

void set_input(const unsigned char *data, size_t size)
{
  size_t n = size < FIRMFUZZ_STDIN_CAP ? size : FIRMFUZZ_STDIN_CAP;
  if (data && n)
    memcpy(firmfuzz_stdin_buf, data, n);
  firmfuzz_stdin_len = n;
  firmfuzz_stdin_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  size_t avail = FIRMFUZZ_STDIN_CAP - firmfuzz_stdin_len;
  size_t n = size < avail ? size : avail;
  if (data && n)
    memcpy(firmfuzz_stdin_buf + firmfuzz_stdin_len, data, n);
  firmfuzz_stdin_len += n;
}

/* ------------------------------------------------------------------ */
/* Firmware globals defined in reconstruction.c (non-static). These    */
/* are reset to power-on defaults before each testcase per             */
/* reset_policy.reset_before_each_testcase = true.                     */
/* ------------------------------------------------------------------ */
extern unsigned char byte_567F01;      /* last observed br0 host count  */
extern unsigned char byte_53C785;      /* cwmp notify flag              */
extern unsigned char dbg_cwmp;         /* cwmp debug printing enable    */
extern unsigned char inform_task_start;/* inform task running flag      */
extern int           dword_58BC6C;     /* pending device-tree root      */
extern int           dword_566320;     /* device stack head             */
extern unsigned int  HostIndex[64];    /* host sub-tree template table  */

/* ------------------------------------------------------------------ */
/* Filesystem worker-RW override for the /proc/net/arp fixture.        */
/* Writes resolve to the worker RW root; shared RO fixtures untouched. */
/* ------------------------------------------------------------------ */
static const char *firmfuzz_rw_base(void)
{
  const char *b = getenv("FIRMFUZZ_FS_RW_BASE");
  if (b && *b)
    return b;
  return "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/"
         "contracts/contract_8606b49f9309/fs_workers";
}

static void firmfuzz_mkdir_p(const char *dir)
{
  char tmp[1024];
  size_t len;
  size_t i;

  snprintf(tmp, sizeof(tmp), "%s", dir);
  len = strlen(tmp);
  for (i = 1; i < len; ++i) {
    if (tmp[i] == '/') {
      tmp[i] = '\0';
      (void)mkdir(tmp, 0755);
      tmp[i] = '/';
    }
  }
  (void)mkdir(tmp, 0755);
}

static void firmfuzz_stage_arp_override(const unsigned char *data, size_t size)
{
  const char *wid = getenv("FIRMFUZZ_WORKER_ID");
  char idbuf[64];
  char dir[1024];
  char path[1024];
  FILE *f;

  if (!wid || !*wid) {
    snprintf(idbuf, sizeof(idbuf), "%ld", (long)getpid());
    wid = idbuf;
  }

  snprintf(dir, sizeof(dir), "%s/%s/proc/net", firmfuzz_rw_base(), wid);
  snprintf(path, sizeof(path), "%s/arp", dir);
  firmfuzz_mkdir_p(dir);

  f = fopen(path, "wb");
  if (f) {
    if (size)
      (void)fwrite(data, 1, size, f);
    (void)fclose(f);
  }
}

static void firmfuzz_reset_state(void)
{
  byte_567F01 = 0;
  byte_53C785 = 0;
  dbg_cwmp = 0;
  inform_task_start = 0;
  dword_58BC6C = 0;
  dword_566320 = 0;
  memset(HostIndex, 0, sizeof(HostIndex));
}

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
  firmfuzz_reset_state();
  set_input(Data, Size);
  firmfuzz_stage_arp_override(Data, Size);
  sub_4D8F2C();
  return 0;
}
