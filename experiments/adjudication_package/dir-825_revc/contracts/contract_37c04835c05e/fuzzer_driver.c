#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Reconstructed entry point (decompiled signature from core source):
 *
 *   int httpauth_keyvalue_buffer_append(char **a1, const char *a2,
 *                                       const char *a3, int a4);
 *
 * a1 points to the caller's buffer object laid out as three pointer-width
 * slots: { items, count, capacity }.
 *
 *   a1[0] (items)     : pointer to an array of 12-byte element records
 *   a1[1] (count)     : current element count
 *   a1[2] (capacity)  : element-slot capacity
 *
 * The original firmware is 32-bit and keeps this as three 4-byte words.
 * Storing the slots in a uintptr_t[3] array keeps the layout correct at any
 * pointer width (no pointer-to-int narrowing is performed by this driver).
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-825_revc/contracts/contract_37c04835c05e/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
int httpauth_keyvalue_buffer_append(char **a1, const char *a2, const char *a3, int a4);

/* Runner-provided modeled-environment setter (overwrite=1 for fuzz values). */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

/*
 * Explicit testcase framing consumed by this driver:
 *   bytes [0..3]         : flags (a4), little-endian int
 *   bytes [4 .. NUL)     : key string (a2)
 *   bytes [NUL+1 .. end) : value string (a3), terminated at next NUL or EOF
 *
 * The three fuzzable request-metadata environment channels (QUERY_STRING,
 * HTTP_COOKIE, HTTP_SOAPACTION) are overridden with bounded copies of the
 * key/value strings above via firmfuzz_setenv.
 */

static void firmfuzz_bounded_copy(char *dst, size_t cap, const uint8_t *src, size_t len) {
  size_t n = (len < cap) ? len : cap;
  if (n > 0 && src != NULL) {
    memcpy(dst, src, n);
  }
  dst[n] = '\0';
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    firmfuzz_env_reset_case();
  int flags = 0;
  size_t off = 0;

  if (Size >= 4) {
    uint32_t f = (uint32_t)Data[0] |
                 ((uint32_t)Data[1] << 8) |
                 ((uint32_t)Data[2] << 16) |
                 ((uint32_t)Data[3] << 24);
    flags = (int)f;
    off = 4;
  }

  size_t rem = (Size > off) ? (Size - off) : 0;
  const uint8_t *body = (rem > 0) ? (Data + off) : NULL;

  /* Find the first NUL to split key from value. */
  const uint8_t *nul = (rem > 0) ? (const uint8_t *)memchr(body, '\0', rem) : NULL;
  size_t key_len = (nul != NULL) ? (size_t)(nul - body) : rem;

  size_t val_off = (nul != NULL) ? (key_len + 1) : rem;
  const uint8_t *val_start = (val_off < rem) ? (body + val_off) : NULL;
  size_t val_rem = (val_off < rem) ? (rem - val_off) : 0;
  const uint8_t *val_nul = (val_rem > 0) ? (const uint8_t *)memchr(val_start, '\0', val_rem) : NULL;
  size_t val_len = (val_nul != NULL) ? (size_t)(val_nul - val_start) : val_rem;

  /* NUL-terminated argument copies (entry uses strdup, which requires NUL). */
  char *key = (char *)malloc(key_len + 1);
  char *val = (char *)malloc(val_len + 1);
  if (key == NULL || val == NULL) {
    free(key);
    free(val);
    return 0;
  }

  firmfuzz_bounded_copy(key, key_len, body, key_len);
  firmfuzz_bounded_copy(val, val_len, val_start, val_len);

  /* Fuzz-driven overrides for modeled request-metadata environment channels. */
  {
    char env_buf[256];
    firmfuzz_bounded_copy(env_buf, sizeof(env_buf) - 1, (const uint8_t *)key, key_len);
    firmfuzz_setenv("QUERY_STRING", env_buf, 1);
    firmfuzz_setenv("HTTP_SOAPACTION", env_buf, 1);
    firmfuzz_bounded_copy(env_buf, sizeof(env_buf) - 1, (const uint8_t *)val, val_len);
    firmfuzz_setenv("HTTP_COOKIE", env_buf, 1);
  }

  /* Fresh caller buffer object: { items = NULL, count = 0, capacity = 0 }. */
  uintptr_t kvbuf[3];
  kvbuf[0] = 0; /* items    */
  kvbuf[1] = 0; /* count    */
  kvbuf[2] = 0; /* capacity */

  httpauth_keyvalue_buffer_append((char **)kvbuf, key, val, flags);

  free(key);
  free(val);

  /* Release the items array the entry may have allocated for the buffer. */
  if (kvbuf[0] != 0) {
    free((void *)kvbuf[0]);
  }

  return 0;
}
