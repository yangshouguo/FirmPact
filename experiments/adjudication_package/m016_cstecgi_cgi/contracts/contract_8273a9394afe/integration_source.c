/*
 * Reconstruction of the bounded source-to-sink path
 *   sub_409758 (entry)  ->  websGetVar  ->  sprintf (sink)
 * contract_8273a9394afe
 *
 * Target ABI: MIPS o32 register conventions ($a0,$a1,$a2,...); the IDA
 * "__fastcall" annotation maps onto the plain o32 call convention.
 *
 * Sink note: sprintf (0x44ecf4) is an imported libc routine
 * (".extern sprintf"; the decompiler returned no body).  It is therefore
 * represented by its standard library declaration through <stdio.h>; no
 * body exists in the firmware to reconstruct and none is invented.  Its
 * only on-path callsite is reconstructed inside websGetVar().
 *
 * The cJSON helpers and nvram_wlan_get_int are also ".extern" imports in
 * this firmware (their disassembly is an extern stub, no body).  They are
 * reconstructed here as self-contained, linkable bodies so the bounded
 * path compiles as a single translation unit while preserving the
 * source-to-sink data flow of the path.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* cJSON (external library)                                           */
/* ------------------------------------------------------------------ */

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_8273a9394afe/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct cJSON {
    struct cJSON *next;         /* 0x00 */
    struct cJSON *prev;         /* 0x04 */
    struct cJSON *child;        /* 0x08 */
    int           type;         /* 0x0C */
    char         *valuestring;  /* 0x10 */
    int           valueint;     /* 0x14 */
    double        valuedouble;  /* 0x18 */
    char         *string;       /* 0x20 */
} cJSON;

/* cJSON node types (standard cJSON numbering, matching websGetVar's
 * dispatch on ObjectItem->type: 0=False, 1=True, 3=Number, 4=String,
 * 6=Object). */
enum {
    cJSON_False  = 0,
    cJSON_True   = 1,
    cJSON_NULL   = 2,
    cJSON_Number = 3,
    cJSON_String = 4,
    cJSON_Array  = 5,
    cJSON_Object = 6
};

extern cJSON *cJSON_CreateObject(void);
extern cJSON *cJSON_CreateString(const char *string);
extern void   cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
extern char  *cJSON_Print(const cJSON *item);
extern void   cJSON_Delete(cJSON *item);
extern cJSON *cJSON_GetObjectItem(const cJSON *object, const char *string);

/* ------------------------------------------------------------------ */
/* Other external library / firmware helpers                          */
/* ------------------------------------------------------------------ */

extern void _assert(const char *expr, const char *file, int line, const char *func);
extern int  nvram_wlan_get_int(int wlan_idx, const char *name);

/* ------------------------------------------------------------------ */
/* Global storage referenced by the path                              */
/* ------------------------------------------------------------------ */
/* Exact sizes/contents of these globals are not recoverable from the
 * export; they are declared as byte buffers whose addresses are the only
 * property the path relies on.                                        */
char word_43908C;        /* default value handed to websGetVar("wifiIdx") */
char word_438730;        /* mid-range signal-level string source          */
char byte_43AFC8;        /* fallback value buffer                         */
char unk_44EBB0[16];     /* scratch buffer for sprintf("%d", ...)         */

/* libnvram's nvram_wlan_get_int is an external .so routine whose body is
 * not exported; the NVRAM "TxPower" read is modeled as an opaque,
 * externally mutable per-radio cell so that both signalLevel branches of
 * sub_409758 (v5 == 100 / (unsigned)(v5 - 36) < 0x40) remain reachable.
 * This value does not reach the sprintf sink -- it only selects the
 * puts() payload -- so it is off the bounded source-to-sink path.        */
int g_nvram_wlan_txpower[8] = {100, 100, 100, 100, 100, 100, 100, 100};

/* ------------------------------------------------------------------ */
/* Path functions                                                     */
/* ------------------------------------------------------------------ */

/* websGetVar -- 0x432798 */
char *websGetVar(cJSON *a1, char *a2, char *a3)
{
  cJSON *ObjectItem; /* $v0 */
  int v6;            /* $v1 */

  if (!a2 || !*a2)
    _assert("var && *var", "cgi_common.c", 668, "websGetVar");
  ObjectItem = cJSON_GetObjectItem(a1, a2);
  if (ObjectItem)
  {
    if (ObjectItem->valuestring)
      return ObjectItem->valuestring;
    v6 = ObjectItem->type;
    if (v6)
    {
      if (v6 == 1)
      {
        return "1";
      }
      else if (v6 == 3)
      {
        sprintf(unk_44EBB0, "%d", ObjectItem->valueint);
        return unk_44EBB0;
      }
      else
      {
        return &byte_43AFC8;
      }
    }
    else
    {
      return &word_43908C;
    }
  }
  return a3;
}

/* sub_409758 -- 0x409758 (entry; registered CGI handler, no callers) */
int sub_409758(cJSON *a1)
{
  char *Var;      /* $v0 */
  int v2;         /* $s0 */
  cJSON *Object;  /* $s1 */
  cJSON *String;  /* $v0 */
  int v5;         /* $v0 */
  cJSON *v6;      /* $v0 */
  cJSON *v7;      /* $v0 */
  char *v8;       /* $s0 */

  Var = websGetVar(a1, "wifiIdx", &word_43908C);
  v2 = atoi(Var);
  Object = cJSON_CreateObject();
  String = cJSON_CreateString("1");
  cJSON_AddItemToObject(Object, "wifiDualband", String);
  v5 = nvram_wlan_get_int(v2, "TxPower");
  if (v5 == 100)
  {
    v6 = cJSON_CreateString("3");
    cJSON_AddItemToObject(Object, "signalLevel", v6);
  }
  else
  {
    if ((unsigned int)(v5 - 36) < 0x40)
      v7 = cJSON_CreateString(&word_438730);
    else
      v7 = cJSON_CreateString("1");
    cJSON_AddItemToObject(Object, "signalLevel", v7);
  }
  v8 = cJSON_Print(Object);
  puts(v8);
  cJSON_Delete(Object);
  free(v8);
  return 1;
}

/* ------------------------------------------------------------------ */
/* Backfilled bodies for the path's external-callee dependencies       */
/* (all ".extern" in the firmware; reconstructed as self-contained     */
/*  implementations with their required internals so the TU links).    */
/* ------------------------------------------------------------------ */

/* __assert (0x44ecb4) -- standard libc assertion: report and abort. */
void _assert(const char *condition, const char *file, int line, const char *function)
{
  sink_hook_fprintf(stderr, "Assertion failed: %s (%s:%d) in %s\n",
          condition ? condition : "", file ? file : "", line,
          function ? function : "");
  abort();
}

/* cJSON internals */
static char *cjson_strdup(const char *str)
{
  size_t len;
  char *copy;

  if (!str)
    return 0;
  len = strlen(str) + 1;
  copy = (char *)malloc(len);
  if (copy)
    memcpy(copy, str, len);
  return copy;
}

static cJSON *cJSON_New_Item(void)
{
  cJSON *node = (cJSON *)calloc(1, sizeof(cJSON));
  return node;
}

void cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)
{
  cJSON *child;

  if (!item)
    return;
  if (item->string)
    free(item->string);
  item->string = cjson_strdup(string);
  item->next = 0;
  item->prev = 0;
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

cJSON *cJSON_GetObjectItem(const cJSON *object, const char *string)
{
  cJSON *c;

  if (!object || !string)
    return 0;
  c = object->child;
  while (c)
  {
    if (c->string && strcmp(c->string, string) == 0)
      return c;
    c = c->next;
  }
  return 0;
}

/* Minimal cJSON string-buffer printer (cJSON_Print returns a malloc'd
 * string, matching the firmware call `v8 = cJSON_Print(Object); free(v8);`). */
typedef struct {
  char  *buf;
  size_t len;
  size_t cap;
} cjson_sb;

static void cjson_sb_init(cjson_sb *sb)
{
  sb->buf = 0;
  sb->len = 0;
  sb->cap = 0;
}

static int cjson_sb_reserve(cjson_sb *sb, size_t extra)
{
  size_t need;
  size_t ncap;
  char  *nbuf;

  need = sb->len + extra + 1;
  if (need <= sb->cap)
    return 1;
  ncap = sb->cap ? sb->cap * 2 : 64;
  while (ncap < need)
    ncap *= 2;
  nbuf = (char *)realloc(sb->buf, ncap);
  if (!nbuf)
    return 0;
  sb->buf = nbuf;
  sb->cap = ncap;
  return 1;
}

static void cjson_sb_append(cjson_sb *sb, const char *s)
{
  size_t n = strlen(s);

  if (!cjson_sb_reserve(sb, n))
    return;
  memcpy(sb->buf + sb->len, s, n);
  sb->len += n;
  sb->buf[sb->len] = '\0';
}

static void cjson_print_value(const cJSON *item, cjson_sb *sb)
{
  char tmp[64];
  const cJSON *c;
  int first;

  switch (item ? item->type : 0)
  {
  case cJSON_False: cjson_sb_append(sb, "false"); break;
  case cJSON_True:  cjson_sb_append(sb, "true");  break;
  case cJSON_NULL:  cjson_sb_append(sb, "null");  break;
  case cJSON_Number:
    sprintf(tmp, "%d", item->valueint);
    cjson_sb_append(sb, tmp);
    break;
  case cJSON_String:
    cjson_sb_append(sb, "\"");
    if (item->valuestring)
      cjson_sb_append(sb, item->valuestring);
    cjson_sb_append(sb, "\"");
    break;
  case cJSON_Array:
    cjson_sb_append(sb, "[");
    first = 1;
    for (c = item->child; c; c = c->next)
    {
      if (!first) cjson_sb_append(sb, ",");
      cjson_print_value(c, sb);
      first = 0;
    }
    cjson_sb_append(sb, "]");
    break;
  case cJSON_Object:
    cjson_sb_append(sb, "{");
    first = 1;
    for (c = item->child; c; c = c->next)
    {
      if (!first) cjson_sb_append(sb, ",");
      cjson_sb_append(sb, "\"");
      if (c->string) cjson_sb_append(sb, c->string);
      cjson_sb_append(sb, "\":");
      cjson_print_value(c, sb);
      first = 0;
    }
    cjson_sb_append(sb, "}");
    break;
  default:
    cjson_sb_append(sb, "null");
    break;
  }
}

char *cJSON_Print(const cJSON *item)
{
  cjson_sb sb;

  cjson_sb_init(&sb);
  cjson_print_value(item, &sb);
  return sb.buf;
}

int nvram_wlan_get_int(int wlan_idx, const char *name)
{
  if (!name)
    return 0;
  if (strcmp(name, "TxPower") == 0)
  {
    if (wlan_idx >= 0 && wlan_idx < 8)
      return g_nvram_wlan_txpower[wlan_idx];
    return 0;
  }
  return 0;
}
