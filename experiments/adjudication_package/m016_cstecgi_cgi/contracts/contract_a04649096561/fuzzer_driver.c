/*
 * sub_40E028_fuzzer.c
 *
 * State-aware libFuzzer harness for reconstructed firmware entry `sub_40E028`
 * (contract contract_a04649096561).
 *
 * Seed ABI (testcase byte framing):
 *   The whole testcase is a firmware environment block:
 *       KEY=VALUE\0  KEY=VALUE\0  ...  \0
 *   The block ends only at the first empty entry (a single NUL terminator in
 *   the position where an entry key would start). There is no stdin segment
 *   for this contract.
 *
 *   Recognized keys:
 *     stationIp  -> builds the cJSON input node passed to the entry as `a1`.
 *                   Numeric values produce a cJSON_Number node (type 3), which
 *                   makes websGetVar() reach the sprintf("%d", valueint) sink.
 *                   Non-numeric values produce a cJSON_String node.
 *     dmz_enable -> firmfuzz_setenv("dmz_enable", value, 1)  (nvram_safe_get path)
 *     dmz_ip     -> firmfuzz_setenv("dmz_ip", value, 1)      (nvram_safe_get path)
 *   Unknown keys are ignored.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

/* Reconstructed cJSON node layout (32-bit firmware offsets). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_a04649096561/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct cJSON {
  struct cJSON *next;
  struct cJSON *prev;
  struct cJSON *child;
  int type;
  char *valuestring;
  int valueint;
  double valuedouble;
  char *string;
} cJSON;

enum {
  CJSON_False  = 0,
  CJSON_True   = 1,
  CJSON_NULL   = 2,
  CJSON_Number = 3,
  CJSON_String = 4,
  CJSON_Array  = 5,
  CJSON_Object = 6
};

/* Entry function defined by the reconstructed core source. */
int sub_40E028(int a1);

/* cJSON helpers provided by the reconstructed core source. */
cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateString(const char *s);
void cJSON_AddItemToObject(cJSON *object, const char *name, cJSON *item);
void cJSON_Delete(cJSON *item);

/* Runtime API (agent5_callable_apis): modeled firmware environment shim. */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

#define FW_VAL_CAP        1024
#define FW_KEY_CAP        64
#define FW_SETENV_VAL_CAP 256

static int key_equals(const char *k, size_t klen, const char *lit, size_t litlen)
{
  return klen == litlen && memcmp(k, lit, litlen) == 0;
}

/* Copy a bounded, NUL-terminated value out of the env block. `dst` must hold
 * at least cap + 1 bytes. */
static size_t copy_value(char *dst, size_t cap, const char *src, size_t slen)
{
  size_t n = slen < cap ? slen : cap;
  if (n)
    memcpy(dst, src, n);
  dst[n] = '\0';
  return n;
}

/* Strict integer parse on a NUL-terminated, bounded buffer. */
static int value_is_int(const char *s, int *out)
{
  const char *p = s;
  int neg = 0;
  long v = 0;

  if (*p == '-') { neg = 1; p++; }
  else if (*p == '+') { p++; }
  if (*p == '\0')
    return 0;

  for (; *p; p++) {
    if (*p < '0' || *p > '9')
      return 0;
    v = v * 10 + (long)(*p - '0');
    if (v > (neg ? 2147483648L : 2147483647L))
      return 0;
  }
  *out = neg ? (int)(-v) : (int)v;
  return 1;
}

/* Convert the cJSON handle to the firmware's 32-bit `int a1` entry argument
 * without casting an address to int. On 32-bit host builds this is lossless;
 * on wider hosts the low word reproduces the firmware ABI. */
static int fw_json_arg(const void *p)
{
  uintptr_t u = (uintptr_t)p;
  int h = 0;
  memcpy(&h, &u, sizeof(h));
  return h;
}

/*
 * Parse the env block from testcase bytes using only bounded scans.
 *   - For each entry, locate its NUL with memchr(Data+off, 0, Size-off).
 *   - Locate '=' with memchr(entry, '=', entry_len).
 *   - The block ends only at an empty entry (Data[off] == '\0'); consume
 *     exactly that single NUL (off += 1) and stop.
 */
static void fuzz_env_block(const uint8_t *Data, size_t Size,
                           char *st_ip_val, int *st_ip_set)
{
  size_t off = 0;
  char key[FW_KEY_CAP];
  char setenv_val[FW_SETENV_VAL_CAP + 1];

  while (off < Size) {
    if (Data[off] == '\0') {
      off += 1; /* empty entry: consume exactly its NUL, then stop */
      break;
    }

    const char *nul = (const char *)memchr(Data + off, '\0', Size - off);
    if (!nul)
      break; /* unterminated trailing entry: bounded stop */

    size_t entlen = (size_t)(nul - (const char *)(Data + off));
    const char *eq = (const char *)memchr(Data + off, '=', entlen);
    if (!eq) {
      off = (size_t)(nul - (const char *)Data) + 1;
      continue;
    }

    size_t klen = (size_t)(eq - (const char *)(Data + off));
    size_t vlen = entlen - klen - 1;

    if (klen >= FW_KEY_CAP)
      klen = FW_KEY_CAP - 1;
    memcpy(key, Data + off, klen);
    key[klen] = '\0';

    const char *val = eq + 1;

    if (key_equals(key, klen, "stationIp", 9)) {
      copy_value(st_ip_val, FW_VAL_CAP, val, vlen);
      *st_ip_set = 1;
    } else if (key_equals(key, klen, "dmz_enable", 10)) {
      copy_value(setenv_val, FW_SETENV_VAL_CAP, val, vlen);
      firmfuzz_setenv("dmz_enable", setenv_val, 1);
    } else if (key_equals(key, klen, "dmz_ip", 6)) {
      copy_value(setenv_val, FW_SETENV_VAL_CAP, val, vlen);
      firmfuzz_setenv("dmz_ip", setenv_val, 1);
    }
    /* unknown keys are ignored */

    off = (size_t)(nul - (const char *)Data) + 1;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char st_ip_val[FW_VAL_CAP + 1];
  int st_ip_set = 0;

  fuzz_env_block(Data, Size, st_ip_val, &st_ip_set);

  cJSON *in = cJSON_CreateObject();
  if (!in) {
    sub_40E028(0);
    return 0;
  }

  if (st_ip_set) {
    int iv = 0;
    if (value_is_int(st_ip_val, &iv)) {
      /* cJSON_Number (type 3): websGetVar reaches sprintf("%d", valueint). */
      cJSON *num = (cJSON *)calloc(1, sizeof(cJSON));
      if (num) {
        num->type = CJSON_Number;
        num->valueint = iv;
        cJSON_AddItemToObject(in, "stationIp", num);
      }
    } else {
      cJSON *str = cJSON_CreateString(st_ip_val);
      if (str)
        cJSON_AddItemToObject(in, "stationIp", str);
    }
  }

  sub_40E028(fw_json_arg(in));
  cJSON_Delete(in);
  return 0;
}
