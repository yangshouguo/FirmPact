/*
 * Reconstruction of source-to-sink path.
 *
 * Entry: sub_402494 (0x402494)
 * Sink : puts (0x44ee18) -- libc import, declared via <stdio.h>
 *
 * Source-to-sink behavior: build a cJSON object populated from NVRAM
 * values, serialize it to a heap string with cJSON_Print, and emit that
 * string through puts. The cJSON object is deleted after the sink call.
 *
 * The 0x44ee18 export is `.extern puts` (IDA decompile returned None), so
 * the sink is the standard C library puts, declared through <stdio.h>;
 * there is no firmware-side body to reconstruct for it.
 *
 * The cJSON_* helpers and nvram_safe_get are external library/OS entry
 * points whose bodies are reconstructed below (minimal, self-contained
 * implementations) so this translation unit compiles and links on its own
 * while preserving the observed call sequence and data flow.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- minimal cJSON type model (matching the field usage in the bodies) ---- */
typedef struct cJSON
{
  struct cJSON *next;
  struct cJSON *prev;
  struct cJSON *child;
  int type;
  char *valuestring;
  char *string;
} cJSON;

enum cJSON_Type
{
  cJSON_Invalid = 0,
  cJSON_String  = 1,
  cJSON_Object  = 2
};

/* ---- forward declarations (single, consistent signatures) ---- */
cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateString(const char *string);
void   cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
void   cJSON_Delete(cJSON *item);
char  *cJSON_Print(cJSON *item);
char  *nvram_safe_get(const char *name);

int sub_402494(void)
{
  void *Object;        // $s0
  char *v1;            // $v0
  void *String;        // $v0
  char *v3;            // $v0
  void *v4;            // $v0
  char *v5;            // $v0
  void *v6;            // $v0
  char *v7;            // $v0
  void *v8;            // $v0
  char *v9;            // $v0
  void *v10;           // $v0
  char *v11;           // $v0
  void *v12;           // $v0
  char *v13;           // $v0
  void *v14;           // $v0
  char *v15;           // $v0

  Object = cJSON_CreateObject();
  v1 = nvram_safe_get("sss_enable");
  String = cJSON_CreateString(v1);
  cJSON_AddItemToObject(Object, "enable", String);
  v3 = nvram_safe_get("wan0_ipaddr");
  v4 = cJSON_CreateString(v3);
  cJSON_AddItemToObject(Object, "server", v4);
  v5 = nvram_safe_get("sss_port");
  v6 = cJSON_CreateString(v5);
  cJSON_AddItemToObject(Object, "port", v6);
  v7 = nvram_safe_get("sss_key");
  v8 = cJSON_CreateString(v7);
  cJSON_AddItemToObject(Object, "password", v8);
  v9 = nvram_safe_get("sss_method");
  v10 = cJSON_CreateString(v9);
  cJSON_AddItemToObject(Object, "encryption", v10);
  v11 = nvram_safe_get("sss_timeout");
  v12 = cJSON_CreateString(v11);
  cJSON_AddItemToObject(Object, "timeout", v12);
  v13 = nvram_safe_get("sss_udp");
  v14 = cJSON_CreateString(v13);
  cJSON_AddItemToObject(Object, "udpFlag", v14);
  v15 = cJSON_Print(Object);
  puts(v15);
  cJSON_Delete(Object);
  return 1;
}


/* ---- internal helpers used by the reconstructed bodies ---- */
static cJSON *cJSON_New_Item(void)
{
  cJSON *item = (cJSON *)calloc(1, sizeof(cJSON));
  return item;
}

static char *cjson_strdup(const char *s)
{
  size_t len;
  char *p;

  if (!s)
    return NULL;
  len = strlen(s) + 1;
  p = (char *)malloc(len);
  if (p)
    memcpy(p, s, len);
  return p;
}

typedef struct
{
  char *buf;
  size_t len;
  size_t cap;
} cjson_sb;

static void cjson_sb_init(cjson_sb *sb)
{
  sb->cap = 256;
  sb->len = 0;
  sb->buf = (char *)malloc(sb->cap);
  if (sb->buf)
    sb->buf[0] = '\0';
}

static void cjson_sb_append(cjson_sb *sb, const char *s, size_t n)
{
  size_t needed;

  if (!sb->buf)
    return;
  needed = sb->len + n + 1;
  if (needed > sb->cap)
  {
    size_t newcap = sb->cap;
    char *nb;

    while (newcap < needed)
      newcap *= 2;
    nb = (char *)realloc(sb->buf, newcap);
    if (!nb)
      return;
    sb->buf = nb;
    sb->cap = newcap;
  }
  if (n)
    memcpy(sb->buf + sb->len, s, n);
  sb->len += n;
  sb->buf[sb->len] = '\0';
}

static void cjson_print_escaped(cjson_sb *sb, const char *s)
{
  const char *p;

  cjson_sb_append(sb, "\"", 1);
  if (s)
  {
    for (p = s; *p; p++)
    {
      if (*p == '"' || *p == '\\')
      {
        char esc[2];
        esc[0] = '\\';
        esc[1] = *p;
        cjson_sb_append(sb, esc, 2);
      }
      else
      {
        cjson_sb_append(sb, p, 1);
      }
    }
  }
  cjson_sb_append(sb, "\"", 1);
}

static void cjson_print_value(cJSON *item, cjson_sb *sb)
{
  cJSON *child;
  int first;

  if (!item)
  {
    cjson_sb_append(sb, "null", 4);
    return;
  }

  if (item->type == cJSON_Object)
  {
    first = 1;
    cjson_sb_append(sb, "{", 1);
    for (child = item->child; child; child = child->next)
    {
      if (!first)
        cjson_sb_append(sb, ",", 1);
      first = 0;
      cjson_print_escaped(sb, child->string);
      cjson_sb_append(sb, ":", 1);
      cjson_print_value(child, sb);
    }
    cjson_sb_append(sb, "}", 1);
  }
  else if (item->type == cJSON_String)
  {
    cjson_print_escaped(sb, item->valuestring);
  }
  else
  {
    cjson_sb_append(sb, "null", 4);
  }
}


/* ---- reconstructed bodies for the on-path library callees ---- */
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
  if (sb.buf)
    cjson_print_value(item, &sb);
  return sb.buf;
}

/*
 * Explicit environment-driven mock standing in for the firmware NVRAM read
 * (nvram_safe_get in this platform reads a named NVRAM variable and returns
 * an empty string when it is absent). No NVRAM API is linked in this
 * reconstruction, so the environment is used as the source of the same
 * named configuration values.
 */
char *nvram_safe_get(const char *name)
{
  static char empty[] = "";
  char *v;

  if (!name)
    return empty;
  v = getenv(name);
  return v ? v : empty;
}
