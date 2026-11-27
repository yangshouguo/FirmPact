/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry function sub_40F434.
 *
 * Entry signature (reconstructed definition):
 *   int sub_40F434(const char *a1, const char *a2);
 *
 * sub_40F434 forwards both arguments to sub_40F290(200, a1, a2, 0, 0),
 * where they are consumed as %s arguments by a stack-bounded sprintf into
 * char s[4100]. Both arguments are attacker-controlled strings; sufficiently
 * long values overflow the fixed destination buffer (memory_corruption).
 *
 * Testcase framing (argv-style): the fuzz bytes are split into a bounded
 * sequence of NUL-terminated strings. The entry consumes the first two
 * strings (action name, service namespace); missing strings fall back to "".
 *
 * Sink note: sprintf/printf/puts callsites in the reconstructed source are
 * deterministically rewritten to the runner's sink-hook runtime. This driver
 * performs no host sink execution of its own and preserves the runner control
 * variable FIRMFUZZ_SINK_REPORT by never mutating the process environment.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_2352b14e7b9e/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
extern int sub_40F434(const char *a1, const char *a2);

#define FIRMFUZZ_MAX_ARGC 16
#define FIRMFUZZ_MAX_ARG_LEN 8192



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
  static char arg_storage[FIRMFUZZ_MAX_ARGC][FIRMFUZZ_MAX_ARG_LEN + 1];
  const char *argv[FIRMFUZZ_MAX_ARGC];
  size_t argc = 0;
  size_t off = 0;

  /*
   * Bounded argv parse. Each entry is delimited by the next NUL byte found
   * with memchr() inside [Data, Data + Size); the final entry runs to the end
   * of input when no NUL remains. No strlen/strchr/strstr is applied to
   * Data-derived pointers before a boundary has been proven.
   */
  while (argc < FIRMFUZZ_MAX_ARGC && off < Size) {
    const uint8_t *nul = memchr(Data + off, '\0', Size - off);
    size_t raw_len = nul ? (size_t)(nul - (Data + off)) : (Size - off);
    size_t copy_len = raw_len;

    if (copy_len > FIRMFUZZ_MAX_ARG_LEN)
      copy_len = FIRMFUZZ_MAX_ARG_LEN;

    memcpy(arg_storage[argc], Data + off, copy_len);
    arg_storage[argc][copy_len] = '\0';
    argv[argc] = arg_storage[argc];
    argc++;

    if (nul == NULL)
      break;              /* final segment reached the end of input */
    off += raw_len + 1;   /* skip exactly one delimiter NUL */
  }

  /* The entry consumes the first two strings; empty input yields "" / "". */
  const char *a1 = (argc > 0) ? argv[0] : "";
  const char *a2 = (argc > 1) ? argv[1] : "";

  sub_40F434(a1, a2);

  return 0;
}
