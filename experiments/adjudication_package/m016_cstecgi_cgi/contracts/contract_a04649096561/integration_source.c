/*
 * Reconstruction for contract contract_a04649096561
 *
 * Source-to-sink path:
 *   sub_40E028 (0x40E028, entry)
 *     -> websGetVar (0x432798) -> sprintf (0x44ECF4, sink)
 *   plus taint-closure callees:
 *     getIfIp   (0x433188)
 *     getIfMask (0x432F94)
 *
 * The sink function `sprintf` is a libc symbol exported as `.extern sprintf`
 * (0x44ECF4, decompile returned None); it has no firmware body to reconstruct
 * and is provided by <stdio.h>.  All other on-path functions are reconstructed
 * from their IDA decompilation with control flow, data flow, ordering and
 * sink-argument construction preserved.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netinet/in.h>

/* ------------------------------------------------------------------ */
/* cJSON type definition (classic cJSON node used by the firmware)     */
/*                                                                     */
/* Field offsets in the 32-bit firmware binary:                        */
/*   +0  next, +4 prev, +8 child, +12 type, +16 valuestring,           */
/*   +20 valueint, +24 valuedouble, +28 string.                        */
/* The decompiled websGetVar walks these via ObjectItem[3..5]          */
/* (type / valuestring / valueint); the reconstruction names the same  */
/* fields, which is the equivalent of the original C source.           */
/* ------------------------------------------------------------------ */

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_a04649096561/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
enum {
  cJSON_False  = 0,
  cJSON_True   = 1,
  cJSON_NULL   = 2,
  cJSON_Number = 3,
  cJSON_String = 4,
  cJSON_Array  = 5,
  cJSON_Object = 6
};

struct cJSON {
  struct cJSON *next;
  struct cJSON *prev;
  struct cJSON *child;
  int type;
  char *valuestring;
  int valueint;
  double valuedouble;
  char *string;
};
typedef struct cJSON cJSON;

/* ------------------------------------------------------------------ */
/* Data referenced by the reconstructed path (originally BSS globals)  */
/* ------------------------------------------------------------------ */

/* 0x43AFC8 : default / empty byte string returned by websGetVar */
char byte_43AFC8;

/* 0x43908C : word-valued storage returned for the cJSON_False branch */
short word_43908C;

/* 0x44EBB0 : scratch buffer used by websGetVar for "%d" formatting */
char unk_44EBB0[32];

/* ------------------------------------------------------------------ */
/* Function prototypes                                                 */
/* ------------------------------------------------------------------ */

void _assert(const char *expr, const char *file, int line, const char *func)
    __attribute__((noreturn));
char *nvram_safe_get(const char *name);

cJSON *cJSON_New_Item(void);
cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateString(const char *s);
void cJSON_AddItemToObject(cJSON *object, const char *name, cJSON *item);
char *cJSON_Print(cJSON *item);
void cJSON_Delete(cJSON *item);
cJSON *cJSON_GetObjectItem(cJSON *object, const char *name);

char *websGetVar(int a1, const char *a2, char *a3);
int getIfIp(const char *ifname, char *buf);
int getIfMask(const char *ifname, char *buf);
int sub_40E028(int a1);

/* ------------------------------------------------------------------ */
/* getIfIp  (0x433188)                                                 */
/* ------------------------------------------------------------------ */
int getIfIp(const char *ifname, char *buf)
{
  int v4;              /* socket fd            // $s0 */
  char v7[24];         /* ifreq name+addr area // [sp+18h] */
  char *v6;            /* inet_ntoa result     // $v0 */

  v4 = socket(2, 1, 0);
  if (v4 < 0)
    return -1;

  strcpy(v7, ifname);
  /* IOCTL cmd 35093 = SIOCGIFADDR; device address lands at ifreq offset 20 */
  if (ioctl(v4, 35093, v7) >= 0)
  {
    v6 = inet_ntoa(*(struct in_addr *)(v7 + 20));
    strcpy(buf, v6);
    close(v4);
    return 0;
  }
  else
  {
    close(v4);
    return -1;
  }
}

/* ------------------------------------------------------------------ */
/* getIfMask (0x432F94)                                                */
/* ------------------------------------------------------------------ */
int getIfMask(const char *ifname, char *buf)
{
  int v4;              /* socket fd            // $s0 */
  char v7[24];         /* ifreq name+addr area // [sp+18h] */
  char *v6;            /* inet_ntoa result     // $v0 */

  v4 = socket(2, 1, 0);
  if (v4 < 0)
    return -1;

  strcpy(v7, ifname);
  /* IOCTL cmd 35099 = SIOCGIFNETMASK; netmask lands at ifreq offset 20 */
  if (ioctl(v4, 35099, v7) >= 0)
  {
    v6 = inet_ntoa(*(struct in_addr *)(v7 + 20));
    strcpy(buf, v6);
    close(v4);
    return 0;
  }
  else
  {
    close(v4);
    return -1;
  }
}

/* ------------------------------------------------------------------ */
/* websGetVar (0x432798)                                               */
/* ------------------------------------------------------------------ */
char *websGetVar(int a1, const char *a2, char *a3)
{
  cJSON *ObjectItem;   /* cJSON item            // $v0 */

  if (!a2 || !*a2)
    _assert("var && *var", "cgi_common.c", 668, "websGetVar");

  ObjectItem = cJSON_GetObjectItem((cJSON *)(uintptr_t)a1, a2);
  if (ObjectItem)
  {
    /* item->valuestring (offset 16) */
    if (ObjectItem->valuestring)
      return ObjectItem->valuestring;

    /* item->type (offset 12) */
    if (ObjectItem->type)
    {
      if (ObjectItem->type == 1)
      {
        return "1";
      }
      else if (ObjectItem->type == 3)
      {
        /* item->valueint (offset 20) -> sink callsite (sprintf, 3 args) */
        sprintf(unk_44EBB0, "%d", ObjectItem->valueint);
        return (char *)unk_44EBB0;
      }
      else
      {
        return (char *)&byte_43AFC8;
      }
    }
    else
    {
      return (char *)&word_43908C;
    }
  }
  return a3;
}

/* ------------------------------------------------------------------ */
/* sub_40E028 (0x40E028) - entry                                       */
/* ------------------------------------------------------------------ */
int sub_40E028(int a1)
{
  void *Object;        /* $s0 */
  char *Var;           /* $s4 */
  char *v4;            /* $v0 */
  void *String;        /* $v0 */
  char *v6;            /* $v0 */
  void *v7;            /* $v0 */
  void *v8;            /* $v0 */
  void *v9;            /* $v0 */
  void *v10;           /* $v0 */
  char *v11;           /* $s1 */
  char v13[32];        /* [sp+18h] BYREF -> getIfIp output (lanIp) */
  char v14[32];        /* [sp+38h] BYREF -> getIfMask output (lanNetmask) */

  Object = cJSON_CreateObject();
  memset(v13, 0, sizeof(v13));
  memset(v14, 0, 32);

  Var = websGetVar(a1, "stationIp", &byte_43AFC8);

  v4 = nvram_safe_get("dmz_enable");
  String = cJSON_CreateString(v4);
  cJSON_AddItemToObject(Object, "enable", String);

  v6 = nvram_safe_get("dmz_ip");
  v7 = cJSON_CreateString(v6);
  cJSON_AddItemToObject(Object, "ip", v7);

  getIfIp("br0", v13);
  getIfMask("br0", v14);

  v8 = cJSON_CreateString(v14);
  cJSON_AddItemToObject(Object, "lanNetmask", v8);

  v9 = cJSON_CreateString(v13);
  cJSON_AddItemToObject(Object, "lanIp", v9);

  v10 = cJSON_CreateString(Var);
  cJSON_AddItemToObject(Object, "stationIp", v10);

  v11 = cJSON_Print(Object);
  puts(v11);
  cJSON_Delete(Object);
  free(v11);
  return 1;
}


/* ------------------------------------------------------------------ */
/* Internal helpers and link-only callee bodies                        */
/* ------------------------------------------------------------------ */

/* cjson_strdup: strdup-like helper for the cJSON API below. */
static char *cjson_strdup(const char *s)
{
  size_t len;
  char *copy;
  if (!s)
    return NULL;
  len = strlen(s);
  copy = (char *)malloc(len + 1);
  if (copy)
    memcpy(copy, s, len + 1);
  return copy;
}

cJSON *cJSON_New_Item(void)
{
  cJSON *item = (cJSON *)calloc(1, sizeof(cJSON));
  return item;
}

cJSON *cJSON_CreateObject(void)
{
  cJSON *item = cJSON_New_Item();
  if (item)
    item->type = cJSON_Object;
  return item;
}

cJSON *cJSON_CreateString(const char *string)
{
  cJSON *item = cJSON_New_Item();
  if (item)
  {
    item->type = cJSON_String;
    item->valuestring = cjson_strdup(string);
  }
  return item;
}

void cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)
{
  cJSON *child;
  if (!item)
    return;
  if (item->string)
    free(item->string);
  item->string = cjson_strdup(string);
  if (!object)
    return;
  child = object->child;
  if (!child)
  {
    object->child = item;
  }
  else
  {
    while (child->next)
      child = child->next;
    child->next = item;
    item->prev = child;
  }
}

void cJSON_Delete(cJSON *c)
{
  cJSON *next;
  while (c)
  {
    next = c->next;
    if (c->child)
      cJSON_Delete(c->child);
    if (c->valuestring)
      free(c->valuestring);
    if (c->string)
      free(c->string);
    free(c);
    c = next;
  }
}

cJSON *cJSON_GetObjectItem(cJSON *object, const char *string)
{
  cJSON *c;
  if (!object || !string)
    return NULL;
  c = object->child;
  while (c)
  {
    if (c->string && strcmp(c->string, string) == 0)
      return c;
    c = c->next;
  }
  return NULL;
}

/* Minimal real JSON serializer backing cJSON_Print. */
typedef struct {
  char *buf;
  size_t len;
  size_t cap;
} cjson_sb;

static void cjson_sb_init(cjson_sb *sb)
{
  sb->buf = (char *)malloc(256);
  sb->len = 0;
  sb->cap = sb->buf ? 256 : 0;
  if (sb->buf)
    sb->buf[0] = '\0';
}

static void cjson_sb_append(cjson_sb *sb, const char *s, size_t n)
{
  size_t need = sb->len + n + 1;
  if (need > sb->cap)
  {
    size_t ncap = sb->cap ? sb->cap : 256;
    char *nb;
    while (ncap < need)
      ncap *= 2;
    nb = (char *)realloc(sb->buf, ncap);
    if (!nb)
      return;
    sb->buf = nb;
    sb->cap = ncap;
  }
  memcpy(sb->buf + sb->len, s, n);
  sb->len += n;
  sb->buf[sb->len] = '\0';
}

static void cjson_sb_puts(cjson_sb *sb, const char *s)
{
  if (s)
    cjson_sb_append(sb, s, strlen(s));
}

static void cjson_print_value(cJSON *item, cjson_sb *sb)
{
  char num[64];
  if (!item)
  {
    cjson_sb_puts(sb, "null");
    return;
  }
  switch (item->type)
  {
  case cJSON_NULL:
    cjson_sb_puts(sb, "null");
    break;
  case cJSON_False:
    cjson_sb_puts(sb, "false");
    break;
  case cJSON_True:
    cjson_sb_puts(sb, "true");
    break;
  case cJSON_Number:
    snprintf(num, sizeof(num), "%d", item->valueint);
    cjson_sb_puts(sb, num);
    break;
  case cJSON_String:
    cjson_sb_puts(sb, "\"");
    if (item->valuestring)
      cjson_sb_puts(sb, item->valuestring);
    cjson_sb_puts(sb, "\"");
    break;
  case cJSON_Array:
  case cJSON_Object:
  default:
    {
      cJSON *child = item->child;
      int first = 1;
      cjson_sb_puts(sb, item->type == cJSON_Array ? "[" : "{");
      while (child)
      {
        if (!first)
          cjson_sb_puts(sb, ",");
        if (item->type == cJSON_Object && child->string)
        {
          cjson_sb_puts(sb, "\"");
          cjson_sb_puts(sb, child->string);
          cjson_sb_puts(sb, "\":");
        }
        cjson_print_value(child, sb);
        first = 0;
        child = child->next;
      }
      cjson_sb_puts(sb, item->type == cJSON_Array ? "]" : "}");
    }
    break;
  }
}

char *cJSON_Print(cJSON *item)
{
  cjson_sb sb;
  cjson_sb_init(&sb);
  if (sb.buf)
    cjson_print_value(item, &sb);
  return sb.buf;
}

/* _assert: the firmware assert backend is noreturn (aborts on failure);
 * restore that control flow instead of a non-aborting fprintf stub. */
void _assert(const char *condition, const char *file, int line, const char *function)
{
  sink_hook_fprintf(stderr, "Assertion failed: %s (%s:%d) in %s\n",
          condition ? condition : "", file ? file : "", line,
          function ? function : "");
  abort();
}

/* nvram_safe_get: off-sink NVRAM config reader.  "safe" means the firmware
 * returns "" instead of NULL for a missing key; approximate the key-value
 * store with the process environment so the entry function stays linkable. */
char *nvram_safe_get(const char *name)
{
  static char empty[] = "";
  char *v;
  if (!name)
    return empty;
  v = getenv(name);
  return v ? v : empty;
}
