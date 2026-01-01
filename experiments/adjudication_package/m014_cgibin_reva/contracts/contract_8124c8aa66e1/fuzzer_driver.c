/*
 * libFuzzer driver for reconstructed firmware entry sub_413744 (0x413744).
 *
 * Target: contract_8124c8aa66e1 (m014_cgibin_reva)
 * Sink  : popen()  -- command_injection (execution / critical)
 *
 * sub_413744 interpolates a1 into "xmldbc -g /portal/entry:%s/<field>"
 * command strings and dispatches each through popen(). The upstream caller
 * sub_413AF4 feeds a1 with a single digit ('1'..'9'), but the reconstructed
 * source-to-sink path makes a1 the attacker-controlled injection point:
 * shell metacharacters in a1 are copied verbatim into the popen() command.
 *
 * Testcase framing (harness seed ABI):
 *   - The whole testcase feeds the entry-index argument a1 (bounded copy,
 *     NUL-terminated), which is the argv_path input channel.
 *   - The same bytes are registered as stdin via set_input() (stdin input
 *     channel declared by the state model).
 *   - Remaining entry arguments (a2..a5) are output buffers sized to mirror
 *     the upstream caller's stack layout.
 *
 * The runner rewrites popen/system/execlp callsites in the reconstructed
 * source to sink hooks; this driver performs no host command execution and
 * emits no fixed per-testcase observations.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Explicit prototype matching the reconstructed definition. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_8124c8aa66e1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_413744(const char *a1, char *a2, char *a3, char *a4, char *a5);

/* -------------------------------------------------------------------------
 * Agent5-generated stdin shim (contract capability "stdin_input").
 *   set_input   : store current testcase buffer, reset read cursor.
 *   push_stdin  : replace stdin bytes via bounded copy (fixed buffer).
 * No pointer to the libFuzzer testcase buffer is retained after the
 * testcase returns.
 * ------------------------------------------------------------------------- */
#define FIRMFUZZ_STDIN_MAX 8192

static unsigned char        g_stdin_buf[FIRMFUZZ_STDIN_MAX];
static const unsigned char *g_stdin_base;
static size_t               g_stdin_size;
static size_t               g_stdin_cursor;

void set_input(const unsigned char *data, size_t size)
{
  g_stdin_base   = data;
  g_stdin_size   = size;
  g_stdin_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  size_t n = size;
  if (n > FIRMFUZZ_STDIN_MAX)
    n = FIRMFUZZ_STDIN_MAX;
  if (n != 0)
    memcpy(g_stdin_buf, data, n);
  g_stdin_base   = g_stdin_buf;
  g_stdin_size   = n;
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
  char a1[65];
  char a2[128];
  char a3[128];
  char a4[256];
  char a5[256];
  size_t n;

  /* Register the testcase as stdin input for reconstructed stdin consumers. */
  set_input(Data, Size);

  /* Frame: testcase bytes -> a1 (entry index string). */
  n = Size;
  if (n > 64)
    n = 64;
  if (n != 0)
    memcpy(a1, Data, n);
  a1[n] = '\0';

  /* Output buffers mirroring sub_413AF4's layout (v9, v10, v11, v12). */
  memset(a2, 0, sizeof(a2));
  memset(a3, 0, sizeof(a3));
  memset(a4, 0, sizeof(a4));
  memset(a5, 0, sizeof(a5));

  (void)sub_413744(a1, a2, a3, a4, a5);

  /* Drop any reference to the testcase buffer before returning. */
  set_input(NULL, 0);
  return 0;
}
