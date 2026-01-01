/*
 * sub_40B260_fuzzer.c - libFuzzer driver for the reconstructed entry
 * sub_40B260 (contract_6a9c34a6d16d).
 *
 * Entry: int __fastcall sub_40B260(char *a1);
 * Its only caller (authenticationcgi_main) passes a zeroed 512-byte stack
 * buffer. The entry reads two CGI environment strings through
 * getenv(&stream._old_offset) and getenv(&stream._chain); the reconstructed
 * globals.c leaves `stream` as a zeroed bss object, so this driver restores the
 * .rodata string literals that IDA could not recover. The runner rewrites the
 * reconstructed getenv() callsites to firmfuzz_getenv() and installs the
 * modeled environment defaults; fuzz-driven values are delivered as a
 * KEY=VALUE\0 ... \0\0 env block through firmfuzz_setenv(name, value, 1).
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "reconstruction.h"

/* Runner-generated fixed-buffer environment shim (agent5_callable). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_6a9c34a6d16d/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/* Lost .rodata env-var names: the ';'/'='-parsed source and the direct-copy
 * fallback that feeds the strcpy sink when the source record does not match. */
static const char kSourceEnv[]   = "QUERY_STRING";
static const char kFallbackEnv[] = "HTTP_COOKIE";

#define MAX_ENV_NAME  128u
#define MAX_ENV_VALUE 8192u

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_env_reset_case();
  char v39[512];          /* caller-shaped entry argument (a1) */
  size_t off = 0;

  /* The caller zeroes the target buffer before invoking the entry. */
  memset(v39, 0, sizeof(v39));

  /* Restore the two environment-variable name literals that the reconstruction
   * dropped from the .rodata-backed `stream` object. Without them the runner's
   * rewritten firmfuzz_getenv(&stream._old_offset) would look up the empty
   * string and never resolve the fuzz-driven values. */
  memset(stream._old_offset, 0, sizeof(stream._old_offset));
  memset(stream._chain, 0, sizeof(stream._chain));
  memcpy(stream._old_offset, kSourceEnv, sizeof(kSourceEnv));
  memcpy(stream._chain, kFallbackEnv, sizeof(kFallbackEnv));

  /* Fuzz bytes frame the env block: KEY=VALUE\0 ... \0\0. Install every entry
   * so the fuzzer can drive QUERY_STRING / HTTP_COOKIE / HTTP_SOAPACTION. */
  while (off < size)
  {
    const uint8_t *nul = (const uint8_t *)memchr(data + off, '\0', size - off);
    if (!nul)
      break;                       /* unterminated trailing bytes -> stop */

    size_t entry_len = (size_t)(nul - (data + off));
    if (entry_len == 0)
    {
      off += 1;                    /* consume exactly the empty-entry NUL */
      break;                       /* end of env block */
    }

    const uint8_t *eq = (const uint8_t *)memchr(data + off, '=', entry_len);
    if (eq)
    {
      size_t key_len = (size_t)(eq - (data + off));
      size_t val_len = entry_len - key_len - 1;

      if (key_len > 0 && key_len < MAX_ENV_NAME)
      {
        char key[MAX_ENV_NAME];
        memcpy(key, data + off, key_len);
        key[key_len] = '\0';

        size_t vlen = val_len < MAX_ENV_VALUE ? val_len : MAX_ENV_VALUE;
        char *value = (char *)malloc(vlen + 1);
        if (value)
        {
          memcpy(value, eq + 1, vlen);
          value[vlen] = '\0';
          firmfuzz_setenv(key, value, 1);
          free(value);
        }
      }
    }
    off += entry_len + 1;
  }

  /* Drive the reconstructed source-to-sink path. */
  sub_40B260(v39);

  return 0;
}
