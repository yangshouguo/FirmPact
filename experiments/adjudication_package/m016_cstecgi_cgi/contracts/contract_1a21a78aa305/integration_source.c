/*
 * Reconstruction for contract_1a21a78aa305
 *
 * Path : sub_40C188 (0x40c188)  ->  snprintf (0x44ee5c)
 *        entry (source observer)      sink (format_string)
 *
 * Evidence:
 *   - sub_40C188 : decompile available (decompile/40C188.c), on-path entry,
 *                  must_preserve = true. Control flow, data flow, cleanup and
 *                  every sink-argument construction are reproduced verbatim.
 *   - snprintf   : export-type = disassembly-fallback, decompile returned None,
 *                  the disassembly is exactly ".extern snprintf" (an imported
 *                  libc symbol, no body in the image). No body is invented;
 *                  its ABI is preserved by <stdio.h> plus the callsites below.
 *
 * ABI recovery for the decompiler-dropped cJSON_CreateNumber argument ($f12):
 *   0x40c21c/0x40c228: mtc1 $v0,$f0 ; cvt.d.w $f12,$f0  -> (double)v1,
 *                      where v1 = nvram_get_int("dhcp_static_x").
 *   0x40c260/0x40c26c: mtc1 $v0,$f0 ; cvt.d.w $f12,$f0  -> (double)nvram_get_int("dhcp_static_arp").
 *   0x40c3a8/0x40c3b4: mtc1 $s4,$f0 ; cvt.d.w $f12,$f0  -> (double)(i+1), where $s4 = i+1.
 */

typedef short __int16;

#include <stdio.h>   /* snprintf, puts */
#include <stdlib.h>  /* free, malloc, realloc, strtol, getenv */
#include <string.h>  /* memset, strlen, memcpy */

/* ---- Self-contained cJSON definition (struct, type constants, helpers) ---- */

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

#define cJSON_False  0
#define cJSON_True   1
#define cJSON_NULL   2
#define cJSON_Number 3
#define cJSON_String 4
#define cJSON_Array  5
#define cJSON_Object 6

/* print buffer used by cJSON_Print */
typedef struct
{
  char *buf;
  size_t len;
  size_t cap;
} cjson_sb;

/* ---- Firmware import prototypes (signatures match the backfilled bodies) ---- */

cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateNumber(double num);
cJSON *cJSON_CreateString(const char *string);
cJSON *cJSON_CreateArray(void);
char  *cJSON_Print(cJSON *item);
void   cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
void   cJSON_Delete(cJSON *c);

int   nvram_get_int(const char *name);
char *nvram_safe_get(const char *name);
void  mac_add_split(const char *mac, void *out);

/* ---- Reconstructed entry-to-sink function ---- */

int sub_40C188()
{
  cJSON *Object; // $s3
  int v1; // $s0
  cJSON *Number; // $v0
  cJSON *v3; // $v0
  char *v4; // $v0
  cJSON *String; // $v0
  char *v6; // $v0
  cJSON *v7; // $v0
  cJSON *Array; // $s6
  int v9; // $s7
  int i; // $s2
  cJSON *v11; // $s1
  cJSON *v12; // $v0
  char *v13; // $v0
  cJSON *v14; // $v0
  char *v15; // $v0
  cJSON *v16; // $v0
  char *v17; // $v0
  cJSON *v18; // $v0
  cJSON *v19; // $v0
  char *v20; // $s0
  char v22[16]; // [sp+18h] [-38h] BYREF
  __int16 v23; // [sp+28h] [-28h]
  char v24[36]; // [sp+2Ch] [-24h] BYREF

  memset(v22, 0, sizeof(v22));
  v23 = 0;
  (void)v23;
  memset(v24, 0, 32);
  Object = cJSON_CreateObject();
  v1 = nvram_get_int("dhcp_static_x");
  Number = cJSON_CreateNumber((double)v1);
  cJSON_AddItemToObject(Object, "enable", Number);
  v3 = cJSON_CreateNumber((double)nvram_get_int("dhcp_static_arp"));
  cJSON_AddItemToObject(Object, "arpEnable", v3);
  v4 = nvram_safe_get("lan_netmask");
  String = cJSON_CreateString(v4);
  cJSON_AddItemToObject(Object, "lanNetmask", String);
  v6 = nvram_safe_get("lan_ipaddr");
  v7 = cJSON_CreateString(v6);
  cJSON_AddItemToObject(Object, "lanIp", v7);
  Array = cJSON_CreateArray();
  cJSON_AddItemToObject(Object, "rule", Array);
  if ( v1 == 1 )
  {
    v9 = nvram_get_int("dhcp_staticnum_x");
    if ( v9 > 0 )
    {
      for ( i = 0; ; ++i )
      {
        v11 = cJSON_CreateObject();
        snprintf(v24, 32, "dhcp_staticmac_x%d", i);
        v12 = cJSON_CreateNumber((double)(i + 1));
        cJSON_AddItemToObject(v11, "idx", v12);
        v13 = nvram_safe_get(v24);
        mac_add_split(v13, v22);
        v14 = cJSON_CreateString(v22);
        cJSON_AddItemToObject(v11, "mac", v14);
        snprintf(v24, 32, "dhcp_staticip_x%d", i);
        v15 = nvram_safe_get(v24);
        v16 = cJSON_CreateString(v15);
        cJSON_AddItemToObject(v11, "ip", v16);
        snprintf(v24, 32, "dhcp_staticname_x%d", i);
        v17 = nvram_safe_get(v24);
        v18 = cJSON_CreateString(v17);
        cJSON_AddItemToObject(v11, "desc", v18);
        snprintf(v24, 32, "delRule%d", i);
        v19 = cJSON_CreateString(v24);
        cJSON_AddItemToObject(v11, "delRuleName", v19);
        cJSON_AddItemToObject(Array, "rule", v11);
        if ( i + 1 >= v9 )
          break;
      }
    }
  }
  v20 = cJSON_Print(Object);
  puts(v20);
  cJSON_Delete(Object);
  free(v20);
  return 1;
}

/* ---- Backfilled firmware callee bodies (linkable, self-contained) ---- */

static char *cjson_strdup(const char *s)
{
  size_t n;
  char *d;
  if (!s)
    return 0;
  n = strlen(s) + 1;
  d = (char *)malloc(n);
  if (d)
    memcpy(d, s, n);
  return d;
}

static cJSON *cJSON_New_Item(void)
{
  cJSON *n = (cJSON *)malloc(sizeof(cJSON));
  if (n)
    memset(n, 0, sizeof(*n));
  return n;
}

static void cjson_sb_init(cjson_sb *sb)
{
  sb->len = 0;
  sb->cap = 256;
  sb->buf = (char *)malloc(sb->cap);
  if (sb->buf)
    sb->buf[0] = '\0';
}

static void cjson_sb_append(cjson_sb *sb, const char *s, size_t n)
{
  char *nb;
  size_t ncap;
  if (!sb || !sb->buf || !s)
    return;
  if (sb->len + n + 1 > sb->cap)
  {
    ncap = sb->cap;
    while (sb->len + n + 1 > ncap)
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
  if (!s)
    return;
  cjson_sb_append(sb, s, strlen(s));
}

static void cjson_print_value(const cJSON *item, cjson_sb *sb)
{
  char num[64];
  const cJSON *c;
  if (!item)
  {
    cjson_sb_puts(sb, "null");
    return;
  }
  switch (item->type)
  {
    case cJSON_Number:
      if ((double)item->valueint == item->valuedouble)
        snprintf(num, sizeof(num), "%d", item->valueint);
      else
        snprintf(num, sizeof(num), "%g", item->valuedouble);
      cjson_sb_puts(sb, num);
      break;
    case cJSON_String:
      cjson_sb_puts(sb, "\"");
      if (item->valuestring)
        cjson_sb_puts(sb, item->valuestring);
      cjson_sb_puts(sb, "\"");
      break;
    case cJSON_Array:
      cjson_sb_puts(sb, "[");
      for (c = item->child; c; c = c->next)
      {
        if (c != item->child)
          cjson_sb_puts(sb, ",");
        cjson_print_value(c, sb);
      }
      cjson_sb_puts(sb, "]");
      break;
    case cJSON_Object:
      cjson_sb_puts(sb, "{");
      for (c = item->child; c; c = c->next)
      {
        if (c != item->child)
          cjson_sb_puts(sb, ",");
        cjson_sb_puts(sb, "\"");
        if (c->string)
          cjson_sb_puts(sb, c->string);
        cjson_sb_puts(sb, "\":");
        cjson_print_value(c, sb);
      }
      cjson_sb_puts(sb, "}");
      break;
    default:
      cjson_sb_puts(sb, "null");
      break;
  }
}

void cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)
{
  cJSON *child;
  if ( !item )
    return;
  if ( item->string )
    free(item->string);
  item->string = cjson_strdup(string);
  if ( !object )
    return;
  child = object->child;
  if ( !child )
  {
    object->child = item;
  }
  else
  {
    while ( child->next )
      child = child->next;
    child->next = item;
    item->prev = child;
  }
}

cJSON *cJSON_CreateArray(void)
{
  cJSON *item = cJSON_New_Item();

  if ( item )
    item->type = cJSON_Array;
  return item;
}

cJSON *cJSON_CreateNumber(double num)
{
  cJSON *item = cJSON_New_Item();
  if ( item )
  {
    item->type = cJSON_Number;
    item->valuedouble = num;
    item->valueint = (int)num;
  }
  return item;
}

cJSON *cJSON_CreateObject(void)
{
  cJSON *item = cJSON_New_Item();
  if ( item )
    item->type = cJSON_Object;
  return item;
}

cJSON *cJSON_CreateString(const char *string)
{
  cJSON *item = cJSON_New_Item();
  if ( item )
  {
    item->type = cJSON_String;
    item->valuestring = cjson_strdup(string);
  }
  return item;
}

void cJSON_Delete(cJSON *c)
{
  cJSON *next;
  while ( c )
  {
    next = c->next;
    if ( c->child )
      cJSON_Delete(c->child);
    if ( c->valuestring )
      free(c->valuestring);
    if ( c->string )
      free(c->string);
    free(c);
    c = next;
  }
}

char *cJSON_Print(cJSON *item)
{
  cjson_sb sb;
  cjson_sb_init(&sb);
  if ( sb.buf )
    cjson_print_value(item, &sb);
  return sb.buf;
}

/* nvram_get_int: preserve the source-read semantics. The value is read from
 * the external nvram store (modelled here as the process environment, same as
 * nvram_safe_get); an absent key yields the default 0, so the v1==1 / v9>0
 * guards stay live and the snprintf sink remains reachable when the store
 * provides dhcp_static_x=1 / dhcp_staticnum_x>0. */
int nvram_get_int(const char *name)
{
  char *v;
  if (!name)
    return 0;
  v = getenv(name);
  return v ? (int)strtol(v, 0, 0) : 0;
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

/* mac_add_split: linkable helper for the on-path MAC formatting call. The
 * decompiler did not retain a body for this import; the output buffer (v22)
 * is filled from the source MAC string, NUL-terminated, and later wrapped by
 * cJSON_CreateString exactly as at the callsite. */
void mac_add_split(const char *mac, void *out)
{
  char *dst = (char *)out;
  size_t n;
  if (!mac || !dst)
    return;
  n = strlen(mac);
  if (n > 15)
    n = 15;
  memcpy(dst, mac, n);
  dst[n] = '\0';
}
