/*
 * LLVMFuzzerTestOneInput driver for reconstructed entry:
 *   cgibin_print_http_status (0x4043bc) -> printf (0x44c52c)
 *
 * contract_id: contract_7995b6b90771
 * entry_binding: argc_argv_envp
 *   invocation template: cgibin_print_http_status(argc, argv)
 *
 * Testcase framing (harness_seed_abi):
 *   [0 .. E)   environment block: KEY=VALUE\0 entries, terminated by an empty
 *              entry (\0).  The empty-entry NUL is consumed exactly once
 *              (offset += 1), so the payload begins immediately after it and
 *              no byte is dropped.
 *   [E .. E+1) one-byte HTTP status selector, mapped onto the reachable switch
 *              arms so every printf callsite can be exercised.
 *   [E+1 .. N) remaining bytes are NUL-split into argv strings; argv[0] and
 *              argv[1] are passed as the a2/a3 (%s) operands of the printf
 *              sink.
 *
 * Runtime API policy: only agent5_callable_apis is used here (firmfuzz_setenv).
 * Target getenv() callsites are rewritten to firmfuzz_getenv by the runner;
 * this driver never calls getenv/unsetenv/putenv directly and defines no
 * private environment table.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define FIRMFUZZ_MAX_ENV_KEY 128
#define FIRMFUZZ_MAX_ENV_VAL 512
#define FIRMFUZZ_MAX_ARGLEN  512

/* Reconstructed entry function (defined in the core source). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_7995b6b90771/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_7995b6b90771/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int cgibin_print_http_status(int a1, const char *a2, const char *a3);

/* Runner-generated callable API (agent5_callable_apis). */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/* Modeled firmware environment defaults from firmware_state_model. */
static void firmfuzz_seed_default_env(void)
{
  firmfuzz_setenv("SERVER_ID", "", 1);
  firmfuzz_setenv("HTTP_SID", "", 1);
  firmfuzz_setenv("HTTP_CALLBACK", "", 1);
  firmfuzz_setenv("HTTP_TIMEOUT", "", 1);
  firmfuzz_setenv("HTTP_NT", "", 1);
  firmfuzz_setenv("REMOTE_ADDR", "127.0.0.1", 1);
  firmfuzz_setenv("REQUEST_METHOD", "POST", 1);
  firmfuzz_setenv("CONTENT_TYPE", "application/x-www-form-urlencoded", 1);
  firmfuzz_setenv("CONTENT_LENGTH", "0", 1);
  firmfuzz_setenv("QUERY_STRING", "", 1);
  firmfuzz_setenv("HTTP_COOKIE", "", 1);
  firmfuzz_setenv("HTTP_SOAPACTION", "", 1);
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
    firmfuzz_env_reset_case();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  size_t off = 0;

  firmfuzz_seed_default_env();

  /* --- Phase 1: environment block ---
   * KEY=VALUE\0 ... KEY=VALUE\0 \0 <payload>
   * The block ends only at an empty entry (a NUL with no KEY=VALUE before it).
   */
  while (off < Size)
  {
    const uint8_t *nul = (const uint8_t *)memchr(Data + off, '\0', Size - off);
    if (nul == NULL)
    {
      off = Size; /* unterminated: treat rest as payload-less */
      break;
    }
    if (nul == Data + off)
    {
      /* Empty entry ends the env block; consume exactly the one NUL byte. */
      off += 1;
      break;
    }

    size_t entry_len = (size_t)(nul - (Data + off));
    const uint8_t *eq = (const uint8_t *)memchr(Data + off, '=', entry_len);
    if (eq != NULL)
    {
      size_t klen = (size_t)(eq - (Data + off));
      size_t vlen = entry_len - klen - 1;
      if (klen > 0 && klen < FIRMFUZZ_MAX_ENV_KEY && vlen < FIRMFUZZ_MAX_ENV_VAL)
      {
        char key[FIRMFUZZ_MAX_ENV_KEY];
        char val[FIRMFUZZ_MAX_ENV_VAL];
        memcpy(key, Data + off, klen);
        key[klen] = '\0';
        memcpy(val, eq + 1, vlen);
        val[vlen] = '\0';
        firmfuzz_setenv(key, val, 1);
      }
    }
    off = (size_t)(nul - Data) + 1;
  }

  /* --- Phase 2: entry payload --- */

  /* a1 (HTTP status code): one-byte selector over the reachable switch arms. */
  static const int kStatusCodes[] = {200, 301, 400, 401, 404, 412, 413, 415};
  int status = 200;
  size_t poff = off;
  if (Size - poff >= 1)
  {
    status = kStatusCodes[Data[poff] %
                          (sizeof(kStatusCodes) / sizeof(kStatusCodes[0]))];
    poff += 1;
  }

  /* a2/a3: first two NUL-split argv strings from the remaining bytes. */
  const char *argv0 = "";
  const char *argv1 = "";
  char arg0buf[FIRMFUZZ_MAX_ARGLEN];
  char arg1buf[FIRMFUZZ_MAX_ARGLEN];
  size_t argi = 0;
  size_t i = poff;
  while (i < Size && argi < 2)
  {
    const uint8_t *nul = (const uint8_t *)memchr(Data + i, '\0', Size - i);
    size_t seg = (nul != NULL) ? (size_t)(nul - (Data + i)) : (Size - i);
    if (seg > FIRMFUZZ_MAX_ARGLEN - 1)
      seg = FIRMFUZZ_MAX_ARGLEN - 1;
    char *dst = (argi == 0) ? arg0buf : arg1buf;
    memcpy(dst, Data + i, seg);
    dst[seg] = '\0';
    if (argi == 0)
      argv0 = dst;
    else
      argv1 = dst;
    argi++;
    if (nul != NULL)
      i = (size_t)(nul - Data) + 1;
    else
      i = Size;
  }

  (void)cgibin_print_http_status(status, argv0, argv1);
  return 0;
}
