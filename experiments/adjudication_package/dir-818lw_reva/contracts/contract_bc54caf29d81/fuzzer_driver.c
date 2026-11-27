/* Generated libFuzzer driver for ssdpcgi_main.
 * Contract: contract_bc54caf29d81
 * Entry:    ssdpcgi_main(int)   (CGI argument count)
 * Sink:     system() -> rewritten to sink_hook_system by the runner.
 *
 * Seed ABI: the fuzz input is a CGI environment block
 *     KEY=VALUE\0 KEY=VALUE\0 ... \0
 * terminated by an empty entry (a lone NUL). The four CGI variables the
 * target actually reads (HTTP_ST, REMOTE_ADDR, REMOTE_PORT, SERVER_ID) are
 * primed with reachable defaults, then overridden by any matching fuzz
 * entry. Bytes after the empty-entry NUL are stdin and are unused by this
 * entry point.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Runner-generated fixed_environment API (agent5_callable). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/* Reconstructed firmware entry (compiled from core source). */
int ssdpcgi_main(int a1);

#define ENV_KEY_MAX 64
#define ENV_VAL_MAX 512

static void set_env_entry(const unsigned char *key, size_t key_len,
                          const unsigned char *val, size_t val_len) {
  char kbuf[ENV_KEY_MAX];
  char vbuf[ENV_VAL_MAX];

  if (key_len == 0 || key_len >= ENV_KEY_MAX)
    return;

  /* Never allow fuzz bytes to clobber runner control environment. */
  if (key_len >= 9 && memcmp(key, "FIRMFUZZ_", 9) == 0)
    return;

  memcpy(kbuf, key, key_len);
  kbuf[key_len] = '\0';

  if (val_len >= ENV_VAL_MAX)
    val_len = ENV_VAL_MAX - 1;
  memcpy(vbuf, val, val_len);
  vbuf[val_len] = '\0';

  firmfuzz_setenv(kbuf, vbuf, 1);
}

static void parse_env_block(const uint8_t *data, size_t size) {
  size_t off = 0;
  while (off < size) {
    const unsigned char *start = data + off;
    const unsigned char *nul =
        (const unsigned char *)memchr(start, '\0', size - off);
    if (nul == NULL)
      break; /* unterminated trailing entry; ignore */

    size_t entry_len = (size_t)(nul - start);
    if (entry_len == 0) {
      /* Empty entry terminates the env block. Consume exactly the single
       * terminating NUL; any following bytes are stdin and are unused by
       * this entry point. */
      off += 1;
      break;
    }

    const unsigned char *eq =
        (const unsigned char *)memchr(start, '=', entry_len);
    if (eq != NULL) {
      size_t key_len = (size_t)(eq - start);
      const unsigned char *val = eq + 1;
      size_t val_len = entry_len - key_len - 1;
      set_env_entry(start, key_len, val, val_len);
    }

    off += entry_len + 1;
  }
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
    firmfuzz_env_reset_case();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  /* The runner injects firmfuzz_env_reset_case() at the top of this
   * function before compilation. */

  /* Prime the CGI environment with reachable defaults so the command
   * builder path executes even for empty/minimal input. */
  firmfuzz_setenv("HTTP_ST", "ssdp:all", 0);
  firmfuzz_setenv("REMOTE_ADDR", "127.0.0.1", 0);
  firmfuzz_setenv("REMOTE_PORT", "1900", 0);
  firmfuzz_setenv("SERVER_ID", "1234", 0);

  /* Fuzz-driven environment overrides. */
  parse_env_block(Data, Size);

  (void)ssdpcgi_main(2);
  return 0;
}
