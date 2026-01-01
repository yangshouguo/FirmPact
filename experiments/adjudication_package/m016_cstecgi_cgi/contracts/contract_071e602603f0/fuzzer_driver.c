/*
 * libFuzzer driver for entry function sub_408CDC
 * Contract: contract_071e602603f0
 *
 * Entry binding (noargs): int sub_408CDC(void);
 *
 * The entry reads NVRAM-style parental-control settings through getenv()
 * (rewritten by the runner to firmfuzz_getenv) and formats per-rule key
 * names into a 32-byte scratch buffer with snprintf before reading each
 * value. The effective sink is snprintf.
 *
 * Input framing: the fuzz bytes are an environment block
 *
 *     KEY=VALUE\0 KEY=VALUE\0 ... KEY=VALUE\0 \0
 *
 * The block ends only at an empty entry (double NUL). Each non-empty entry
 * is installed into the modeled firmware environment with
 * firmfuzz_setenv(name, value, 1). Two structural defaults open the
 * parental-control loop so the snprintf path is exercised even for an empty
 * testcase; fuzz-driven entries override them.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Reconstructed entry function (defined in the core source). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_071e602603f0/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_408CDC(void);

/* Runner-generated fixed-buffer firmware environment shim (callable API). */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

#define FIRMFUZZ_ENV_KEY_MAX 63u
#define FIRMFUZZ_ENV_VAL_MAX 511u

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  size_t offset = 0;

  /* Modeled defaults: enable=1 and num=2 open the loop so the snprintf
   * sink is reached even for an empty testcase. Fuzz entries below use
   * overwrite=1 and are applied afterward, so they win. */
  firmfuzz_setenv("sch_parental_enable", "1", 1);
  firmfuzz_setenv("sch_parental_num", "2", 1);

  while (offset < Size)
  {
    const char *entry = (const char *)(Data + offset);
    const char *nul = (const char *)memchr(Data + offset, '\0', Size - offset);
    size_t entry_len;
    int terminated = 1;

    if (!nul)
    {
      /* No NUL before end of input: treat the remainder as a final entry,
       * bounded by Size. */
      entry_len = Size - offset;
      terminated = 0;
    }
    else
    {
      entry_len = (size_t)(nul - entry);
    }

    if (entry_len == 0)
    {
      /* Empty entry => env block terminator (double NUL). Consume exactly
       * the single NUL byte this empty entry occupies. This target has no
       * stdin consumer, so any bytes after it are simply left unconsumed. */
      offset += 1;
      break;
    }

    {
      const char *eq = (const char *)memchr(entry, '=', entry_len);
      if (eq)
      {
        size_t key_len = (size_t)(eq - entry);
        size_t val_len = entry_len - key_len - 1;
        char key[FIRMFUZZ_ENV_KEY_MAX + 1];
        char value[FIRMFUZZ_ENV_VAL_MAX + 1];
        size_t k = key_len < FIRMFUZZ_ENV_KEY_MAX ? key_len : FIRMFUZZ_ENV_KEY_MAX;
        size_t v = val_len < FIRMFUZZ_ENV_VAL_MAX ? val_len : FIRMFUZZ_ENV_VAL_MAX;

        memcpy(key, entry, k);
        key[k] = '\0';
        memcpy(value, eq + 1, v);
        value[v] = '\0';

        if (key[0] != '\0')
          firmfuzz_setenv(key, value, 1);
      }
    }

    if (!terminated)
      break;

    offset = (size_t)(nul - entry) + 1; /* skip entry bytes + its NUL */
  }

  sub_408CDC();
  return 0;
}
