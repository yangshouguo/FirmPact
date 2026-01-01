/*
 * libFuzzer driver for entry function sub_4FDCC0
 * contract_id: contract_11f032c06163
 *
 * Entry binding (runtime_api_contract): style "bytes"
 *   invocation: sub_4FDCC0(Data, Size)
 *   prototype:  int sub_4FDCC0(unsigned char *a1, int a2, int a3);
 *
 * a1 is the station MAC address (6 bytes) read by the reconstructed entry.
 * The runner-injected filesystem sandbox and sink-hook runtime handle
 * /tmp/mainStations and the system() observation; this driver only feeds
 * testcase bytes into the entry and manages the stdin shim required by the
 * runtime API contract.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_11f032c06163/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4FDCC0(unsigned char *a1, int a2, int a3);

/* ------------------------------------------------------------------ */
/* stdin_input shim (agent5_generated: implement_and_call)             */
/* ------------------------------------------------------------------ */
static const unsigned char *g_stdin_data;
static size_t g_stdin_size;
static size_t g_stdin_cursor;

/* Bounded copy buffer for push_stdin append/replace. */
static unsigned char g_stdin_buf[4096];

void set_input(const unsigned char *data, size_t size)
{
  g_stdin_data = data;
  g_stdin_size = size;
  g_stdin_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  if (size > sizeof(g_stdin_buf))
    size = sizeof(g_stdin_buf);
  if (data != 0 && size != 0)
    memcpy(g_stdin_buf, data, size);
  g_stdin_data = g_stdin_buf;
  g_stdin_size = size;
  g_stdin_cursor = 0;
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
  unsigned char mac[6];

  set_input(Data, Size);

  /* The real caller always supplies a 6-byte MAC address pointer. Copy the
   * testcase bytes into a bounded 6-byte buffer so short inputs cannot read
   * past the fuzz buffer inside sub_4FDCC0's sprintf. */
  memset(mac, 0, sizeof(mac));
  if (Data != 0 && Size != 0) {
    size_t n = Size < sizeof(mac) ? Size : sizeof(mac);
    memcpy(mac, Data, n);
  }

  sub_4FDCC0(mac, (int)Size, 0);

  /* Do not retain testcase pointers after the testcase returns. */
  g_stdin_data = 0;
  g_stdin_size = 0;
  g_stdin_cursor = 0;

  return 0;
}
