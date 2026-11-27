/*
 * libFuzzer harness driver for ssdpcgi_main (contract_bc54caf29d81).
 *
 * Source-to-sink path:
 *   ssdpcgi_main (0x40f390) -> lxmldbc_system (0x414514) -> system (0x4354d8)
 *
 * ssdpcgi_main reads attacker-influenced CGI environment variables
 * (HTTP_ST, REMOTE_ADDR, REMOTE_PORT, SERVER_ID) and forwards a
 * vsnprintf-formatted shell command to the `system` sink. The testcase
 * bytes are framed as a KEY=VALUE\0 environment block terminated by an
 * empty entry (double NUL); each entry is installed via the runner-provided
 * firmfuzz_setenv shim so fuzz bytes reach the sink arguments.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Runner-generated fixed-buffer firmware environment shim. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/* Entry function (defined in reconstruction.c). */
int ssdpcgi_main(int a1);

#define FIRMFUZZ_MAX_KEY 128
#define FIRMFUZZ_MAX_VAL 1024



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
    firmfuzz_env_reset_case();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  /*
   * Modeled defaults for the CGI env vars read by ssdpcgi_main. Set them
   * first so the entry's NULL checks pass even when the fuzzer does not
   * supply a value; fuzz-driven env-block entries override below.
   */
  firmfuzz_setenv("HTTP_ST", "", 1);
  firmfuzz_setenv("REMOTE_ADDR", "127.0.0.1", 1);
  firmfuzz_setenv("REMOTE_PORT", "", 1);
  firmfuzz_setenv("SERVER_ID", "", 1);

  /*
   * Env-block ABI: entries are KEY=VALUE\0, the env block ends only at an
   * empty entry (double NUL, \0\0), and stdin begins immediately after the
   * empty-entry NUL. When offset points at the empty entry, consume exactly
   * that one NUL (offset += 1), not offset += 2.
   */
  size_t off = 0;
  while (off < Size) {
    if (Data[off] == '\0') {
      /* Empty entry terminates the env block. */
      off += 1;
      break;
    }

    const char *start = (const char *)Data + off;
    const char *nul = (const char *)memchr(start, '\0', Size - off);
    if (nul == NULL) {
      /* No NUL boundary inside Size; stop rather than over-read. */
      break;
    }
    size_t entry_len = (size_t)(nul - start);

    const char *eq = (const char *)memchr(start, '=', entry_len);
    if (eq != NULL && eq > start) {
      size_t klen = (size_t)(eq - start);
      size_t vlen = entry_len - klen - 1;
      char key[FIRMFUZZ_MAX_KEY];
      char val[FIRMFUZZ_MAX_VAL];

      if (klen >= sizeof(key)) klen = sizeof(key) - 1;
      if (vlen >= sizeof(val)) vlen = sizeof(val) - 1;

      memcpy(key, start, klen);
      key[klen] = '\0';
      memcpy(val, eq + 1, vlen);
      val[vlen] = '\0';

      firmfuzz_setenv(key, val, 1);
    }

    off += entry_len + 1;
  }

  /*
   * Bytes from `off` onward are stdin. ssdpcgi_main does not read stdin, so
   * they are intentionally ignored (stdin is in the contract's ignored
   * input kinds).
   */

  ssdpcgi_main(2);
  return 0;
}
