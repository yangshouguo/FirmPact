/*
 * libFuzzer driver for sub_402494 (noargs int entry).
 *
 * The entry builds a cJSON object from NVRAM-backed values read through
 * nvram_safe_get() -> getenv() and emits the serialized JSON via puts().
 * Fuzzed bytes are framed as a bounded KEY=VALUE\0 env block; each entry
 * is installed into the modeled firmware environment with firmfuzz_setenv.
 *
 * Env-block ABI (see harness spec):
 *   KEY=VALUE\0 ... KEY=VALUE\0 \0  [stdin bytes, unused by this target]
 * The env block terminates at the first empty entry (the double-NUL
 * terminator); stdin bytes (if any) begin immediately after that second
 * NUL and are not consumed by this target.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int sub_402494(void);

/* runner-generated fixed-buffer firmware environment shim */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

#define FIRMFUZZ_MAX_KEY      255
#define FIRMFUZZ_MAX_ENTRIES  64

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  size_t off = 0;
  unsigned int entries = 0;

  while (off < Size && entries < FIRMFUZZ_MAX_ENTRIES)
  {
    const char *nul = (const char *)memchr(Data + off, '\0', Size - off);
    if (!nul)
      break;   /* unterminated trailing bytes: stop parsing */

    size_t elen = (size_t)(nul - (const char *)(Data + off));
    if (elen == 0)
    {
      /* Empty entry: end of the env block. Consume exactly the one
       * empty-entry NUL so any following stdin bytes are preserved. */
      off += 1;
      break;
    }

    const char *eq = (const char *)memchr((const char *)(Data + off), '=', elen);
    if (eq != NULL)
    {
      size_t klen = (size_t)(eq - (const char *)(Data + off));
      if (klen > 0 && klen <= FIRMFUZZ_MAX_KEY)
      {
        char key[FIRMFUZZ_MAX_KEY + 1];
        memcpy(key, Data + off, klen);
        key[klen] = '\0';
        /* value runs from eq+1 to nul, already NUL-terminated inside Data */
        firmfuzz_setenv(key, eq + 1, 1);
      }
    }

    off += elen + 1;   /* advance past this entry's terminating NUL */
    entries++;
  }

  sub_402494();
  return 0;
}
