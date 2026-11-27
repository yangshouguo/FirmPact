/*
 * Reconstruction of sub_408CDC (0x408cdc)
 * Contract: contract_071e602603f0
 * Source-to-sink path: sub_408CDC -> snprintf (0x44ee5c)
 *
 * The entry function builds a cJSON document from NVRAM parental-control
 * settings and formats each per-rule key name into a 32-byte scratch buffer
 * with snprintf before reading the corresponding NVRAM value.
 *
 * snprintf (0x44ee5c) is an external libc symbol (see 44EE5C.asm, which is
 * generated as ".extern snprintf"); it is provided by <stdio.h>. Its
 * callsite argument construction (dest, size=32, format string, index i)
 * is preserved here exactly as emitted by the caller.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* cJSON (bundled library) - faithful minimal implementation          */
/* ------------------------------------------------------------------ */

/* cJSON item type constants (values match the upstream cJSON library). */
#define cJSON_False  0
#define cJSON_True   1
#define cJSON_NULL   2
#define cJSON_Number 3
#define cJSON_String 4
#define cJSON_Array  5
#define cJSON_Object 6

typedef struct cJSON
{
  struct cJSON *next;
  struct cJSON *prev;
  struct cJSON *child;
  int type;
  char *valuestring;
  int valueint;
  double valuedouble;
  char *string;
} cJSON;

/* Public cJSON API used by the entry function. */
cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateString(const char *string);
cJSON *cJSON_CreateArray(void);
cJSON *cJSON_CreateNumber(double num);
void cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
char *cJSON_Print(cJSON *item);
void cJSON_Delete(cJSON *item);

/* NVRAM accessors (input-controllable via environment). */
char *nvram_safe_get(const char *name);
int nvram_get_int(const char *name);

/* Internal helpers. */
static cJSON *cJSON_New_Item(void);
static char *cjson_strdup(const char *str);

/* Growable string buffer used by the JSON printer. */
typedef struct
{
  char *buf;
  size_t len;
  size_t cap;
} cjson_sb;

static void cjson_sb_init(cjson_sb *sb)
{
  sb->buf = NULL;
  sb->len = 0;
  sb->cap = 0;
}

static void cjson_sb_put(cjson_sb *sb, const char *s, size_t n)
{
  if (sb->len + n + 1 > sb->cap)
  {
    size_t newcap = sb->cap ? sb->cap * 2 : 64;
    char *nb;
    while (newcap < sb->len + n + 1)
      newcap *= 2;
    nb = (char *)realloc(sb->buf, newcap);
    if (!nb)
      return;
    sb->buf = nb;
    sb->cap = newcap;
  }
  memcpy(sb->buf + sb->len, s, n);
  sb->len += n;
  sb->buf[sb->len] = '\0';
}

static void cjson_print_string(const char *s, cjson_sb *sb)
{
  cjson_sb_put(sb, "\"", 1);
  if (s)
  {
    while (*s)
    {
      unsigned char c = (unsigned char)*s++;
      switch (c)
      {
      case '"':  cjson_sb_put(sb, "\\\"", 2); break;
      case '\\': cjson_sb_put(sb, "\\\\", 2); break;
      case '\b': cjson_sb_put(sb, "\\b", 2); break;
      case '\f': cjson_sb_put(sb, "\\f", 2); break;
      case '\n': cjson_sb_put(sb, "\\n", 2); break;
      case '\r': cjson_sb_put(sb, "\\r", 2); break;
      case '\t': cjson_sb_put(sb, "\\t", 2); break;
      default:
        if (c < 0x20)
        {
          char tmp[8];
          snprintf(tmp, sizeof(tmp), "\\u%04x", c);
          cjson_sb_put(sb, tmp, 6);
        }
        else
        {
          cjson_sb_put(sb, (const char *)&c, 1);
        }
        break;
      }
    }
  }
  cjson_sb_put(sb, "\"", 1);
}

static void cjson_print_number(double d, cjson_sb *sb)
{
  char tmp[64];
  int len;
  if (d == (double)((int)d))
    len = snprintf(tmp, sizeof(tmp), "%d", (int)d);
  else
    len = snprintf(tmp, sizeof(tmp), "%g", d);
  if (len > 0)
    cjson_sb_put(sb, tmp, (size_t)len);
}

static void cjson_print_value(const cJSON *item, cjson_sb *sb)
{
  const cJSON *child;
  if (!item)
  {
    cjson_sb_put(sb, "null", 4);
    return;
  }
  switch (item->type)
  {
  case cJSON_False:
    cjson_sb_put(sb, "false", 5);
    break;
  case cJSON_True:
    cjson_sb_put(sb, "true", 4);
    break;
  case cJSON_NULL:
    cjson_sb_put(sb, "null", 4);
    break;
  case cJSON_Number:
    cjson_print_number(item->valuedouble, sb);
    break;
  case cJSON_String:
    cjson_print_string(item->valuestring, sb);
    break;
  case cJSON_Array:
    cjson_sb_put(sb, "[", 1);
    child = item->child;
    while (child)
    {
      cjson_print_value(child, sb);
      child = child->next;
      if (child)
        cjson_sb_put(sb, ",", 1);
    }
    cjson_sb_put(sb, "]", 1);
    break;
  case cJSON_Object:
    cjson_sb_put(sb, "{", 1);
    child = item->child;
    while (child)
    {
      cjson_print_string(child->string, sb);
      cjson_sb_put(sb, ":", 1);
      cjson_print_value(child, sb);
      child = child->next;
      if (child)
        cjson_sb_put(sb, ",", 1);
    }
    cjson_sb_put(sb, "}", 1);
    break;
  default:
    cjson_sb_put(sb, "null", 4);
    break;
  }
}

static cJSON *cJSON_New_Item(void)
{
  return (cJSON *)calloc(1, sizeof(cJSON));
}

static char *cjson_strdup(const char *str)
{
  size_t len;
  char *copy;
  if (!str)
    return NULL;
  len = strlen(str);
  copy = (char *)malloc(len + 1);
  if (!copy)
    return NULL;
  memcpy(copy, str, len + 1);
  return copy;
}

cJSON *cJSON_CreateObject(void)
{
  cJSON *item = cJSON_New_Item();
  if (item)
    item->type = cJSON_Object;
  return item;
}

cJSON *cJSON_CreateArray(void)
{
  cJSON *item = cJSON_New_Item();
  if (item)
    item->type = cJSON_Array;
  return item;
}

cJSON *cJSON_CreateNumber(double num)
{
  cJSON *item = cJSON_New_Item();
  if (item)
  {
    item->type = cJSON_Number;
    item->valuedouble = num;
    item->valueint = (int)num;
  }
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
    item->prev = NULL;
    item->next = NULL;
  }
  else
  {
    while (child->next)
      child = child->next;
    child->next = item;
    item->prev = child;
    item->next = NULL;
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

char *cJSON_Print(cJSON *item)
{
  cjson_sb sb;
  cjson_sb_init(&sb);
  cjson_print_value(item, &sb);
  if (!sb.buf)
    return cjson_strdup("");
  return sb.buf;
}

char *nvram_safe_get(const char *name)
{
  static char empty[] = "";
  char *v;
  if (!name)
    return empty;
  v = getenv(name);
  return v ? v : empty;
}

int nvram_get_int(const char *name)
{
  char *v;
  if (!name)
    return 0;
  v = getenv(name);
  return v ? atoi(v) : 0;
}

/* ------------------------------------------------------------------ */
/* sub_408CDC @ 0x408cdc                                              */
/* ------------------------------------------------------------------ */
int sub_408CDC(void)
{
  cJSON *Object;      // $s4
  char *v1;           // $s0  (sch_parental_enable string)
  cJSON *String;      // $v0
  cJSON *Array;       // $s5
  int v4;             // $s6  (sch_parental_num)
  int i;              // $s2
  cJSON *v6;          // $s1  (per-rule object)
  cJSON *Number;      // $v0
  char *v8;           // $v0
  cJSON *v9;          // $v0
  char *v10;          // $v0
  cJSON *v11;         // $v0
  char *v12;          // $v0
  cJSON *v13;         // $v0
  char *v14;          // $v0
  cJSON *v15;         // $v0
  cJSON *v16;         // $v0
  char *v17;          // $s0  (printed JSON)
  char v19[32];       // [sp+18h] [-20h] BYREF  (32-byte scratch buffer)

  memset(v19, 0, sizeof(v19));
  Object = cJSON_CreateObject();
  v1 = nvram_safe_get("sch_parental_enable");
  String = cJSON_CreateString(v1);
  cJSON_AddItemToObject(Object, "enable", String);
  Array = cJSON_CreateArray();
  cJSON_AddItemToObject(Object, "rule", Array);
  if (atoi(v1) == 1)
  {
    v4 = nvram_get_int("sch_parental_num");
    if (v4 > 0)
    {
      for (i = 0; ; ++i)
      {
        v6 = cJSON_CreateObject();
        Number = cJSON_CreateNumber((double)(i + 1));
        cJSON_AddItemToObject(v6, "idx", Number);
        snprintf(v19, 32, "sch_parental_mac_x%d", i);
        v8 = nvram_safe_get(v19);
        v9 = cJSON_CreateString(v8);
        cJSON_AddItemToObject(v6, "mac", v9);
        snprintf(v19, 32, "sch_parental_time_x%d", i);
        v10 = nvram_safe_get(v19);
        v11 = cJSON_CreateString(v10);
        cJSON_AddItemToObject(v6, "time", v11);
        snprintf(v19, 32, "sch_parental_state_x%d", i);
        v12 = nvram_safe_get(v19);
        v13 = cJSON_CreateString(v12);
        cJSON_AddItemToObject(v6, "state", v13);
        snprintf(v19, 32, "sch_parental_desc_x%d", i);
        v14 = nvram_safe_get(v19);
        v15 = cJSON_CreateString(v14);
        cJSON_AddItemToObject(v6, "desc", v15);
        snprintf(v19, 32, "delRule%d", i);
        v16 = cJSON_CreateString(v19);
        cJSON_AddItemToObject(v6, "delRuleName", v16);
        cJSON_AddItemToObject(Array, "rule", v6);
        if (i + 1 >= v4)
          break;
      }
    }
  }
  v17 = cJSON_Print(Object);
  puts(v17);
  cJSON_Delete(Object);
  free(v17);
  return 1;
}
