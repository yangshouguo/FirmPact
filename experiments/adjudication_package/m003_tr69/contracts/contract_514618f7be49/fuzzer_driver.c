/*
 * LLVMFuzzerTestOneInput driver for decompiled entry `getACWpsInfo`.
 *
 * Reconstructed entry signature (defined in core source getACWpsInfo.c):
 *   int getACWpsInfo(const char *a1, char *a2, int a3);
 *
 *   a1 : caller-supplied selector / "device_name" string. This is the fuzz
 *        source and carries the command-injection sink dataflow:
 *            sprintf(v8, "cat /var/secath0 | grep %s > %s", a1, "/tmp/wpsInfo");
 *            system(v8);
 *   a2 : output buffer (the firmware caller sub_4E9530 uses char[36], len 33).
 *   a3 : output buffer capacity (firmware caller passes 33).
 *
 * Seed ABI (explicit and simple):
 *   - The whole testcase byte stream is the fuzzed `a1` selector string,
 *     NUL-terminated via a bounded copy (embedded NUL bytes truncate the
 *     string, which is the expected C-string semantics).
 *   - The same bytes are also delivered to the stdin shim via set_input so
 *     any reconstructed stdin consumer sees them.
 *
 * Sink observation (system / fopen / unlink) is performed by the runner's
 * deterministic sink-hook rewrite of the reconstructed core source; this
 * driver does not execute host commands and does not emit static sink
 * observations.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry function. Defined in the core source compiled alongside
 * this driver. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_514618f7be49/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int getACWpsInfo(const char *a1, char *a2, int a3);

/* ------------------------------------------------------------------ */
/* stdin byte-stream shim (agent5_generated capability: stdin_input).  */
/* ------------------------------------------------------------------ */

#define FIRMFUZZ_STDIN_CAP 8192u

static unsigned char firmfuzz_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t firmfuzz_stdin_len = 0;
static size_t firmfuzz_stdin_pos = 0;

/* Store the current testcase buffer and reset the read cursor. The
 * implementation must not retain pointers after the testcase returns, so the
 * bytes are copied into a fixed static buffer. */
void set_input(const unsigned char *data, size_t size)
{
  if (size > sizeof(firmfuzz_stdin_buf))
    size = sizeof(firmfuzz_stdin_buf);
  memcpy(firmfuzz_stdin_buf, data, size);
  firmfuzz_stdin_len = size;
  firmfuzz_stdin_pos = 0;
}

/* Append (or, when the cursor/len are reset, replace) stdin bytes for
 * reconstructed stdin consumers using bounded copies only. */
void push_stdin(const unsigned char *data, size_t size)
{
  size_t room = sizeof(firmfuzz_stdin_buf) - firmfuzz_stdin_len;
  if (size > room)
    size = room;
  memcpy(firmfuzz_stdin_buf + firmfuzz_stdin_len, data, size);
  firmfuzz_stdin_len += size;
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
  char out[36];
  char *device_name;

  /* Feed the stdin shim with the current testcase bytes. */
  set_input(data, size);

  /* Build the fuzzed selector string (a1) with a guaranteed NUL terminator. */
  device_name = (char *)malloc(size + 1);
  if (device_name == NULL)
    return 0;
  memcpy(device_name, data, size);
  device_name[size] = '\0';

  /* Mirror the firmware caller sub_4E9530: char v4[36]; memset(v4, 0, 0x21);
   * getACWpsInfo("device_name=", v4, 33). */
  memset(out, 0, sizeof(out));
  getACWpsInfo(device_name, out, 33);

  free(device_name);
  return 0;
}
