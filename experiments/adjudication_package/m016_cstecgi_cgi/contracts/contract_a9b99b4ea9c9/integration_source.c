/*
 * Reconstructed source-to-sink slice for contract_a9b99b4ea9c9.
 *
 *   entry : sub_409900   (0x409900)
 *   sink  : sprintf      (0x44ecf4)
 *
 * Path: sub_409900  ->  websGetVar  ->  sprintf
 *
 * Bodies are reconstructed from the IDA decompilation inlined in the
 * contract.  The decompiler dropped several register/ABI-carried
 * arguments; those are recovered from the disassembly of sub_409900
 * (0x409900) and the isWiFiOff stub (0x433420):
 *   - is_interface_up() receives the caller's interface name in $a0.
 *     sub_409900 loads it in the delay slots at 0x40999C ("rai0"),
 *     0x4099F0 ("ra0") and 0x409A30 (addiu $a0,sp,var_C -> the v31
 *     buffer); isWiFiOff never touches $a0, so the jalr is_interface_up
 *     at 0x433438 receives that name unchanged.  isWiFiOff must forward
 *     it:  BOOL isWiFiOff(const char *ifname)
 *           { return is_interface_up(ifname) == 0; }
 *   - cJSON_CreateNumber takes a double in $f12 (cvt.d.w / ldc1 f12),
 *     so the value produced by isWiFiOff()/nvram_*() is its argument.
 *   - accessEnabled: nvram_wlan_get_int(v4,"guest_lan_isolate")==1 ?
 *     0.0 : dbl_4394A0 (branch 0x409E48, ldc1 at 0x409E60).
 *     dbl_4394A0 @0x4394A0 is 00 00 00 00 00 00 F0 3F == 1.0
 *     (confirmed from the .rodata memory dump).
 *
 * sprintf is a libc extern; prototype from <stdio.h>; its variadic
 * argument surface ("%d", valueint) is preserved verbatim from
 * websGetVar.
 *
 * The cJSON / nvram / is_interface_up helpers are imported library
 * APIs (see imports.txt) outside the source-to-sink function list.
 * Self-contained linkable bodies are supplied below so the delivered
 * translation unit compiles and links on its own.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_a9b99b4ea9c9/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef int BOOL;

/* cJSON node type tags (match upstream cJSON). */
enum {
  cJSON_False  = 0,
  cJSON_True   = 1,
  cJSON_NULL   = 2,
  cJSON_Number = 3,
  cJSON_String = 4,
  cJSON_Array  = 5,
  cJSON_Object = 6
};

/* cJSON object model.  Field order matches the original 32-byte node:
 *   +0 next  +4 prev  +8 child  +12 type
 *   +16 valuestring  +20 valueint  +24 valuedouble  +28 string
 * websGetVar indexes [3]=type, [4]=valuestring, [5]=valueint. */
typedef struct cJSON {
  struct cJSON *next;
  struct cJSON *prev;
  struct cJSON *child;
  int           type;
  char         *valuestring;
  int           valueint;
  double        valuedouble;
  char         *string;
} cJSON;

/* cJSON API (imported; bodies provided below). */
cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateString(const char *string);
cJSON *cJSON_CreateNumber(double num);
void   cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
char  *cJSON_Print(cJSON *item);
void   cJSON_Delete(cJSON *item);
cJSON *cJSON_GetObjectItem(cJSON *object, const char *string);

/* Platform / NVRAM API (imported; bodies provided below). */
char *nvram_wlan_get(int index, const char *name);
int   nvram_wlan_get_int(int index, const char *name);
int   nvram_get_int(const char *name);
int   is_interface_up(const char *ifname);

/* Assertion helper (cgi_common.c). */
void _assert(const char *cond, const char *file, int line, const char *func);

/* IDA-named data globals referenced by the slice. */
unsigned short word_43908C = 0x0030; /* @0x43908C : "0"  (websGetVar default) */
unsigned short word_438730 = 0x0032; /* @0x438730 : "2"  (encryptionType)      */
char           byte_43AFC8 = 0x00;   /* @0x43AFC8 : ""   (empty string)        */
char           unk_44EBB0[32];       /* @0x44EBB0 : "%d" scratch buffer        */
const double   dbl_4394A0 = 1.0;     /* @0x4394A0 : 0x3FF0000000000000 = 1.0   */

/* Path prototypes. */
char *websGetVar(cJSON *a1, const char *a2, char *a3);
BOOL  isWiFiOff(const char *ifname);
int   sub_409900(cJSON *a1);

/* ------------------------------------------------------------------ */
/* websGetVar @ 0x432798  (source accessor; contains the sprintf sink) */
/* ------------------------------------------------------------------ */
char *websGetVar(cJSON *a1, const char *a2, char *a3)
{
  cJSON *ObjectItem;
  int v6;

  if ( !a2 || !*a2 )
    _assert("var && *var", "cgi_common.c", 668, "websGetVar");
  ObjectItem = cJSON_GetObjectItem(a1, a2);
  if ( ObjectItem )
  {
    if ( ObjectItem->valuestring )
      return ObjectItem->valuestring;
    v6 = ObjectItem->type;
    if ( v6 )
    {
      if ( v6 == 1 )
      {
        return "1";
      }
      else if ( v6 == 3 )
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
      return (char *)&word_43908C;
    }
  }
  return a3;
}

/* ------------------------------------------------------------------ */
/* isWiFiOff @ 0x433420                                               */
/* ------------------------------------------------------------------ */
BOOL isWiFiOff(const char *ifname)
{
  return is_interface_up(ifname) == 0;
}

/* ------------------------------------------------------------------ */
/* sub_409900 @ 0x409900  (entry)                                     */
/* ------------------------------------------------------------------ */
int sub_409900(cJSON *a1)
{
  cJSON *Object;
  char *Var;
  int v4;
  cJSON *Number;
  cJSON *v6;
  char *v7;
  cJSON *String;
  int v9;
  char *v10;
  cJSON *v11;
  char *v12;
  cJSON *v13;
  cJSON *v14;
  cJSON *v15;
  char *v16;
  cJSON *v17;
  char *v18;
  cJSON *v19;
  char *v20;
  cJSON *v21;
  char *v22;
  cJSON *v23;
  char *v24;
  cJSON *v25;
  cJSON *v26;
  cJSON *v27;
  cJSON *v28;
  char *v29;
  int v31[3]; /* [sp+18h] interface-name buffer ("rai1"/"ra1") */

  v31[0] = 0;
  v31[1] = 0;
  Object = cJSON_CreateObject();
  Var = websGetVar(a1, "wifiIdx", (char *)&word_43908C);
  v4 = atoi(Var);
  if ( v4 )
  {
    strcpy((char *)v31, "rai1");
    Number = cJSON_CreateNumber((double)isWiFiOff("rai0"));
    cJSON_AddItemToObject(Object, "mainWifiOff", Number);
  }
  else
  {
    strcpy((char *)v31, "ra1");
    Number = cJSON_CreateNumber((double)isWiFiOff("ra0"));
    cJSON_AddItemToObject(Object, "mainWifiOff", Number);
  }
  v6 = cJSON_CreateNumber((double)isWiFiOff((const char *)v31));
  cJSON_AddItemToObject(Object, "wifiOff", v6);
  v7 = nvram_wlan_get(v4, "guest_ssid");
  String = cJSON_CreateString(v7);
  cJSON_AddItemToObject(Object, "ssid", String);
  if ( nvram_get_int("wifi_wepwpa_support") != 1 )
  {
LABEL_17:
    v22 = nvram_wlan_get(v4, "guest_wpa_psk");
    v23 = cJSON_CreateString(v22);
    cJSON_AddItemToObject(Object, "key", v23);
    goto LABEL_18;
  }
  v9 = nvram_wlan_get_int(v4, "guest_encryption_way");
  v10 = nvram_wlan_get(v4, "guest_encryption_way");
  v11 = cJSON_CreateString(v10);
  cJSON_AddItemToObject(Object, "encryptionWay", v11);
  v12 = nvram_wlan_get(v4, "guest_key_type");
  v13 = cJSON_CreateString(v12);
  cJSON_AddItemToObject(Object, "keyType", v13);
  if ( (unsigned int)(v9 - 1) >= 2 )
  {
    v18 = nvram_wlan_get(v4, "guest_crypto");
    if ( !strcmp(v18, "tkip") )
    {
      v19 = cJSON_CreateString("3");
      cJSON_AddItemToObject(Object, "encryptionType", v19);
    }
    else
    {
      v20 = nvram_wlan_get(v4, "guest_crypto");
      if ( !strcmp(v20, "aes") )
        v21 = cJSON_CreateString("4");
      else
        v21 = cJSON_CreateString("5");
      cJSON_AddItemToObject(Object, "encryptionType", v21);
    }
    goto LABEL_17;
  }
  if ( nvram_wlan_get_int(v4, "guest_wep_x") == 1 )
  {
    v14 = cJSON_CreateString("1");
    cJSON_AddItemToObject(Object, "encryptionType", v14);
  }
  else if ( nvram_wlan_get_int(v4, "guest_wep_x") == 2 )
  {
    v15 = cJSON_CreateString((char *)&word_438730);
    cJSON_AddItemToObject(Object, "encryptionType", v15);
  }
  v16 = nvram_wlan_get(v4, "guest_key1");
  v17 = cJSON_CreateString(v16);
  cJSON_AddItemToObject(Object, "key", v17);
LABEL_18:
  v24 = nvram_wlan_get(v4, "guest_closed");
  v25 = cJSON_CreateString(v24);
  cJSON_AddItemToObject(Object, "hssid", v25);
  v26 = cJSON_CreateNumber(nvram_wlan_get_int(v4, "guest_lan_isolate") == 1 ? 0.0 : dbl_4394A0);
  cJSON_AddItemToObject(Object, "accessEnabled", v26);
  v27 = cJSON_CreateNumber((double)nvram_get_int("guest_radio_sch_enable"));
  cJSON_AddItemToObject(Object, "wifiSchEnabled", v27);
  v28 = cJSON_CreateString("1");
  cJSON_AddItemToObject(Object, "wifiDualband", v28);
  v29 = cJSON_Print(Object);
  puts(v29);
  cJSON_Delete(Object);
  free(v29);
  return 1;
}

/* ------------------------------------------------------------------ */
/* Backfilled linkable bodies for imported library / platform helpers. */
/* These are NOT in the source-to-sink function list; they only need to */
/* compile and link so the delivered slice is a valid translation unit. */
/* ------------------------------------------------------------------ */

static char *cjson_strdup(const char *s)
{
  size_t len;
  char *p;
  if ( !s )
    return 0;
  len = strlen(s);
  p = (char *)malloc(len + 1);
  if ( p )
    memcpy(p, s, len + 1);
  return p;
}

static cJSON *cJSON_New_Item(void)
{
  return (cJSON *)calloc(1, sizeof(cJSON));
}

void _assert(const char *condition, const char *file, int line, const char *function)
{
  sink_hook_fprintf(stderr, "Assertion failed: %s (%s:%d) in %s\n",
          condition ? condition : "", file ? file : "", line,
          function ? function : "");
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

cJSON *cJSON_GetObjectItem(cJSON *object, const char *string)
{
  cJSON *c;
  if ( !object || !string )
    return 0;
  c = object->child;
  while ( c )
  {
    if ( c->string && strcmp(c->string, string) == 0 )
      return c;
    c = c->next;
  }
  return 0;
}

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

static void cjson_sb_grow(cjson_sb *sb, size_t need)
{
  size_t ncap;
  char *nb;
  if ( sb->len + need + 1 <= sb->cap )
    return;
  ncap = sb->cap ? sb->cap * 2 : 64;
  while ( ncap < sb->len + need + 1 )
    ncap *= 2;
  nb = (char *)realloc(sb->buf, ncap);
  if ( !nb )
    return;
  sb->buf = nb;
  sb->cap = ncap;
}

static void cjson_sb_append(cjson_sb *sb, const char *s, size_t n)
{
  cjson_sb_grow(sb, n);
  if ( !sb->buf )
    return;
  memcpy(sb->buf + sb->len, s, n);
  sb->len += n;
  sb->buf[sb->len] = '\0';
}

static void cjson_sb_puts(cjson_sb *sb, const char *s)
{
  if ( s )
    cjson_sb_append(sb, s, strlen(s));
}

static void cjson_print_value(cJSON *item, cjson_sb *sb)
{
  char numbuf[64];
  cJSON *child;
  if ( !item )
  {
    cjson_sb_puts(sb, "null");
    return;
  }
  switch ( item->type )
  {
    case cJSON_False:
      cjson_sb_puts(sb, "false");
      break;
    case cJSON_True:
      cjson_sb_puts(sb, "true");
      break;
    case cJSON_NULL:
      cjson_sb_puts(sb, "null");
      break;
    case cJSON_Number:
      if ( item->valuedouble == (double)item->valueint )
        snprintf(numbuf, sizeof(numbuf), "%d", item->valueint);
      else
        snprintf(numbuf, sizeof(numbuf), "%.17g", item->valuedouble);
      cjson_sb_puts(sb, numbuf);
      break;
    case cJSON_String:
      cjson_sb_append(sb, "\"", 1);
      cjson_sb_puts(sb, item->valuestring);
      cjson_sb_append(sb, "\"", 1);
      break;
    case cJSON_Array:
      cjson_sb_puts(sb, "[");
      child = item->child;
      while ( child )
      {
        cjson_print_value(child, sb);
        child = child->next;
        if ( child )
          cjson_sb_puts(sb, ",");
      }
      cjson_sb_puts(sb, "]");
      break;
    case cJSON_Object:
    default:
      cjson_sb_puts(sb, "{");
      child = item->child;
      while ( child )
      {
        cjson_sb_append(sb, "\"", 1);
        cjson_sb_puts(sb, child->string);
        cjson_sb_append(sb, "\":", 2);
        cjson_print_value(child, sb);
        child = child->next;
        if ( child )
          cjson_sb_puts(sb, ",");
      }
      cjson_sb_puts(sb, "}");
      break;
  }
}

char *cJSON_Print(cJSON *item)
{
  cjson_sb sb;
  cjson_sb_init(&sb);
  cjson_print_value(item, &sb);
  if ( !sb.buf )
    return cjson_strdup("");
  return sb.buf;
}

/* Platform probes / NVRAM getters: imported APIs, not on the
 * source-to-sink path.  Minimal link-only bodies. */
int is_interface_up(const char *ifname)
{
  (void)ifname;
  return 0;
}

int nvram_get_int(const char *name)
{
  (void)name;
  return 0;
}

char *nvram_wlan_get(int index, const char *name)
{
  (void)index;
  (void)name;
  return 0;
}

int nvram_wlan_get_int(int index, const char *name)
{
  (void)index;
  (void)name;
  return 0;
}
