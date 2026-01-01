/*
 * Reconstruction for contract_d76b089d750d
 * entry_function : sub_401B40 (0x401b40)
 * sink_function  : sprintf   (0x44ecf4, libc)
 *
 * Source-to-sink path:
 *   sub_401B40 -> cJSON_Parse -> websGetVar -> cJSON_CreateString
 *              -> cJSON_AddItemToObject -> cJSON_Print -> puts
 *   websGetVar -> (type==3) sprintf(unk_44EBB0, "%d", valueint)
 *
 * cJSON object layout (32-bit ABI):
 *   +0x00 next, +0x04 prev, +0x08 child, +0x0C type,
 *   +0x10 valuestring, +0x14 valueint, +0x18 valuedouble, +0x20 string
 *
 * cJSON type values (classic cJSON): False=0, True=1, NULL=2,
 *   Number=3, String=4, Array=5, Object=6.
 *   websGetVar: item->valuestring -> return it; type==1 -> "1";
 *   type==3 -> sprintf("%d", valueint); type==0 -> &word_43908C;
 *   else -> &byte_43AFC8; item==NULL -> default(a3).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---------------- cJSON (required ABI-visible layout) ---------------- */

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_d76b089d750d/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct cJSON {
  struct cJSON *next;        /* +0x00 */
  struct cJSON *prev;        /* +0x04 */
  struct cJSON *child;       /* +0x08 */
  int type;                  /* +0x0C */
  char *valuestring;         /* +0x10 */
  int valueint;              /* +0x14 */
  double valuedouble;        /* +0x18 */
  char *string;              /* +0x20 */
} cJSON;

#define cJSON_False  0
#define cJSON_True   1
#define cJSON_NULL   2
#define cJSON_Number 3
#define cJSON_String 4
#define cJSON_Array  5
#define cJSON_Object 6

cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateString(const char *string);
void cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
void cJSON_Delete(cJSON *item);
cJSON *cJSON_GetObjectItem(const cJSON *object, const char *string);
cJSON *cJSON_Parse(const char *value);
char *cJSON_Print(cJSON *item);

static char *cjson_strdup(const char *str)
{
  size_t len;
  char *copy;
  if (!str)
    return NULL;
  len = strlen(str);
  copy = (char *)malloc(len + 1);
  if (copy)
    memcpy(copy, str, len + 1);
  return copy;
}

static cJSON *cJSON_New_Item(void)
{
  cJSON *node = (cJSON *)malloc(sizeof(cJSON));
  if (node)
    memset(node, 0, sizeof(cJSON));
  return node;
}

/* ---- print buffer ---- */
typedef struct printbuffer {
  char *buf;
  size_t len;
  size_t cap;
} printbuffer;

static int pb_ensure(printbuffer *pb, size_t need)
{
  size_t newcap;
  char *nb;
  if (pb->len + need + 1 <= pb->cap)
    return 1;
  newcap = pb->cap ? pb->cap * 2 : 256;
  while (newcap < pb->len + need + 1)
    newcap *= 2;
  nb = (char *)realloc(pb->buf, newcap);
  if (!nb)
    return 0;
  pb->buf = nb;
  pb->cap = newcap;
  return 1;
}

static void pb_strn(printbuffer *pb, const char *s, size_t n)
{
  if (!pb_ensure(pb, n))
    return;
  memcpy(pb->buf + pb->len, s, n);
  pb->len += n;
  pb->buf[pb->len] = '\0';
}

static void pb_str(printbuffer *pb, const char *s)
{
  pb_strn(pb, s, strlen(s));
}

static void pb_char(printbuffer *pb, char c)
{
  if (!pb_ensure(pb, 1))
    return;
  pb->buf[pb->len++] = c;
  pb->buf[pb->len] = '\0';
}

static void print_string(cJSON *item, printbuffer *pb)
{
  const char *ptr = item->valuestring ? item->valuestring : "";
  pb_char(pb, '"');
  while (*ptr)
  {
    unsigned char c = (unsigned char)*ptr;
    switch (c)
    {
      case '"':  pb_str(pb, "\\\""); break;
      case '\\': pb_str(pb, "\\\\"); break;
      case '\b': pb_str(pb, "\\b");  break;
      case '\f': pb_str(pb, "\\f");  break;
      case '\n': pb_str(pb, "\\n");  break;
      case '\r': pb_str(pb, "\\r");  break;
      case '\t': pb_str(pb, "\\t");  break;
      default:
        if (c < 32)
        {
          char tmp[8];
          snprintf(tmp, sizeof(tmp), "\\u%04x", c);
          pb_str(pb, tmp);
        }
        else
          pb_char(pb, (char)c);
        break;
    }
    ptr++;
  }
  pb_char(pb, '"');
}

static void print_value(cJSON *item, printbuffer *pb)
{
  if (!item)
  {
    pb_str(pb, "null");
    return;
  }
  switch (item->type)
  {
    case cJSON_False: pb_str(pb, "false"); break;
    case cJSON_True:  pb_str(pb, "true");  break;
    case cJSON_NULL:  pb_str(pb, "null");  break;
    case cJSON_Number:
    {
      char tmp[64];
      double d = item->valuedouble;
      if (d == (double)(int)d && d >= -2147483648.0 && d <= 2147483647.0)
        snprintf(tmp, sizeof(tmp), "%d", item->valueint);
      else
        snprintf(tmp, sizeof(tmp), "%.17g", d);
      pb_str(pb, tmp);
      break;
    }
    case cJSON_String:
      print_string(item, pb);
      break;
    case cJSON_Array:
    {
      cJSON *child = item->child;
      pb_char(pb, '[');
      while (child)
      {
        print_value(child, pb);
        child = child->next;
        if (child)
          pb_char(pb, ',');
      }
      pb_char(pb, ']');
      break;
    }
    case cJSON_Object:
    {
      cJSON *child = item->child;
      pb_char(pb, '{');
      while (child)
      {
        if (child->string)
        {
          const char *s = child->string;
          pb_char(pb, '"');
          while (*s)
          {
            if (*s == '"' || *s == '\\')
              pb_char(pb, '\\');
            pb_char(pb, *s);
            s++;
          }
          pb_char(pb, '"');
        }
        else
          pb_str(pb, "\"\"");
        pb_char(pb, ':');
        print_value(child, pb);
        child = child->next;
        if (child)
          pb_char(pb, ',');
      }
      pb_char(pb, '}');
      break;
    }
    default:
      pb_str(pb, "null");
      break;
  }
}

char *cJSON_Print(cJSON *item)
{
  printbuffer pb;
  memset(&pb, 0, sizeof(pb));
  print_value(item, &pb);
  return pb.buf;
}

/* ---- parse ---- */

static const char *parse_value(cJSON *item, const char *value);
static const char *parse_string(cJSON *item, const char *str);
static const char *parse_number(cJSON *item, const char *num);
static const char *parse_array(cJSON *item, const char *value);
static const char *parse_object(cJSON *item, const char *value);
static const char *skip(const char *in);

static const char *skip(const char *in)
{
  while (in && *in && (unsigned char)*in <= 32)
    in++;
  return in;
}

static unsigned int parse_hex4(const char *str)
{
  unsigned int h = 0;
  int i;
  for (i = 0; i < 4; i++)
  {
    h <<= 4;
    if (str[i] >= '0' && str[i] <= '9')
      h += (unsigned int)(str[i] - '0');
    else if (str[i] >= 'A' && str[i] <= 'F')
      h += 10u + (unsigned int)(str[i] - 'A');
    else if (str[i] >= 'a' && str[i] <= 'f')
      h += 10u + (unsigned int)(str[i] - 'a');
    else
      return 0;
  }
  return h;
}

static const char *parse_value(cJSON *item, const char *value)
{
  if (!value)
    return NULL;
  if (!strncmp(value, "null", 4))
  {
    item->type = cJSON_NULL;
    return value + 4;
  }
  if (!strncmp(value, "false", 5))
  {
    item->type = cJSON_False;
    return value + 5;
  }
  if (!strncmp(value, "true", 4))
  {
    item->type = cJSON_True;
    item->valueint = 1;
    return value + 4;
  }
  if (*value == '"')
    return parse_string(item, value);
  if (*value == '-' || (*value >= '0' && *value <= '9'))
    return parse_number(item, value);
  if (*value == '[')
    return parse_array(item, value);
  if (*value == '{')
    return parse_object(item, value);
  return NULL;
}

static const char *parse_string(cJSON *item, const char *str)
{
  const char *ptr = str + 1;
  char *ptr2;
  char *out;
  int len = 0;

  if (*str != '"')
    return NULL;

  while (*ptr != '"' && *ptr && ++len)
  {
    if (*ptr++ == '\\')
      ptr++;
  }

  out = (char *)malloc((size_t)len + 1);
  if (!out)
    return NULL;

  ptr = str + 1;
  ptr2 = out;
  while (*ptr != '"' && *ptr)
  {
    if (*ptr != '\\')
    {
      *ptr2++ = *ptr++;
    }
    else
    {
      ptr++;
      switch (*ptr)
      {
        case 'b': *ptr2++ = '\b'; break;
        case 'f': *ptr2++ = '\f'; break;
        case 'n': *ptr2++ = '\n'; break;
        case 'r': *ptr2++ = '\r'; break;
        case 't': *ptr2++ = '\t'; break;
        case 'u':
        {
          unsigned int uc = parse_hex4(ptr + 1);
          ptr += 4;
          if (uc < 0x80)
            *ptr2++ = (char)uc;
          else if (uc < 0x800)
          {
            *ptr2++ = (char)(0xC0 | (uc >> 6));
            *ptr2++ = (char)(0x80 | (uc & 0x3F));
          }
          else
          {
            *ptr2++ = (char)(0xE0 | (uc >> 12));
            *ptr2++ = (char)(0x80 | ((uc >> 6) & 0x3F));
            *ptr2++ = (char)(0x80 | (uc & 0x3F));
          }
          break;
        }
        default: *ptr2++ = *ptr; break;
      }
      ptr++;
    }
  }
  *ptr2 = '\0';
  if (*ptr == '"')
    ptr++;

  item->valuestring = out;
  item->type = cJSON_String;
  return ptr;
}

static const char *parse_number(cJSON *item, const char *num)
{
  char *end;
  double n = strtod(num, &end);
  item->valuedouble = n;
  item->valueint = (int)n;
  item->type = cJSON_Number;
  return end;
}

static const char *parse_array(cJSON *item, const char *value)
{
  cJSON *child;
  if (*value != '[')
    return NULL;
  item->type = cJSON_Array;
  value = skip(value + 1);
  if (*value == ']')
    return value + 1;

  item->child = child = cJSON_New_Item();
  if (!item->child)
    return NULL;
  value = skip(parse_value(child, skip(value)));
  if (!value)
    return NULL;

  while (*value == ',')
  {
    cJSON *new_item = cJSON_New_Item();
    if (!new_item)
      return NULL;
    child->next = new_item;
    new_item->prev = child;
    child = new_item;
    value = skip(parse_value(child, skip(value + 1)));
    if (!value)
      return NULL;
  }

  if (*value == ']')
    return value + 1;
  return NULL;
}

static const char *parse_object(cJSON *item, const char *value)
{
  cJSON *child;
  if (*value != '{')
    return NULL;
  item->type = cJSON_Object;
  value = skip(value + 1);
  if (*value == '}')
    return value + 1;

  item->child = child = cJSON_New_Item();
  if (!item->child)
    return NULL;
  value = skip(parse_string(child, skip(value)));
  if (!value)
    return NULL;
  child->string = child->valuestring;
  child->valuestring = NULL;
  if (*value != ':')
    return NULL;
  value = skip(parse_value(child, skip(value + 1)));
  if (!value)
    return NULL;

  while (*value == ',')
  {
    cJSON *new_item = cJSON_New_Item();
    if (!new_item)
      return NULL;
    child->next = new_item;
    new_item->prev = child;
    child = new_item;
    value = skip(parse_string(child, skip(value + 1)));
    if (!value)
      return NULL;
    child->string = child->valuestring;
    child->valuestring = NULL;
    if (*value != ':')
      return NULL;
    value = skip(parse_value(child, skip(value + 1)));
    if (!value)
      return NULL;
  }

  if (*value == '}')
    return value + 1;
  return NULL;
}

cJSON *cJSON_Parse(const char *value)
{
  cJSON *item = cJSON_New_Item();
  if (!item)
    return NULL;
  if (!parse_value(item, skip(value)))
  {
    cJSON_Delete(item);
    return NULL;
  }
  return item;
}

/* ---- constructors / accessors / delete ---- */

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
    object->child = item;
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

cJSON *cJSON_GetObjectItem(const cJSON *object, const char *string)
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

/* ---------------- firmware helpers ---------------- */

int f_exist(const char *path)
{
  return access(path, F_OK) == 0;
}

int doSystem(const char *cmd)
{
  return system(cmd);
}

static void _assert(const char *assertion, const char *file, int line,
                    const char *function)
{
  sink_hook_fprintf(stderr, "Assertion `%s' failed: file %s, line %d, function %s\n",
          assertion, file, line, function);
  abort();
}

/* ---------------- global storage touched by sink-argument construction ---------------- */

char byte_43AFC8;            /* empty-string default fallback byte        */
unsigned short word_43908C;  /* static string returned for cJSON_False    */
char unk_44EBB0[32];         /* scratch buffer for "%d" sink formatting   */

/* ---------------- websGetVar @ 0x432798 ---------------- */

char *websGetVar(cJSON *a1, const char *a2, char *a3)
{
  cJSON *ObjectItem;

  if (!a2 || !*a2)
    _assert("var && *var", "cgi_common.c", 668, "websGetVar");

  ObjectItem = cJSON_GetObjectItem(a1, a2);
  if (ObjectItem)
  {
    if (ObjectItem->valuestring)                 /* item[4] @ +0x10 */
      return ObjectItem->valuestring;
    if (ObjectItem->type)                        /* item[3] @ +0x0C */
    {
      if (ObjectItem->type == 1)
      {
        return "1";
      }
      else if (ObjectItem->type == 3)
      {
        sprintf(unk_44EBB0, "%d", ObjectItem->valueint);  /* item[5] @ +0x14 */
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

/* ---------------- sub_401B40 @ 0x401b40 (entry) ---------------- */

int sub_401B40(void)
{
  void *v0 = NULL;       /* malloc'd file buffer ($s2)             */
  cJSON *Object;         /* cJSON_CreateObject() result ($s1)      */
  FILE *v2;              /* fopen() result ($s0)                   */
  long v3;               /* ftell() file size ($s3)                */
  cJSON *v4;             /* cJSON_Parse() result ($v0)             */
  cJSON *v5;             /* parsed config ($s0)                    */
  char *v6;              /* cJSON_Print(Object) error-path result  */
  char *Var;             /* websGetVar("mac") ($v0)                */
  cJSON *String;         /* cJSON_CreateString($v0)                */
  char *v10;             /* websGetVar("SN") ($v0)                 */
  cJSON *v11;            /* cJSON_CreateString($v0)                */
  char *v12;             /* cJSON_Print(Object) ($s0)              */
  char v13[128];         /* [sp+18h] path BYREF                     */

  memset(v13, 0, sizeof(v13));
  Object = cJSON_CreateObject();
  strcpy(v13, "/var/tmp/dapeng/dev_info");
  if (!f_exist(v13))
    doSystem("/usr/sbin/dapeng start");
  if (f_exist(v13))
  {
    v2 = fopen(v13, "rb");
    fseek(v2, 0, 2);            /* SEEK_END */
    v3 = ftell(v2);
    fseek(v2, 0, 0);            /* SEEK_SET */
    v0 = malloc((size_t)(v3 + 1));
    fread(v0, 1, (size_t)v3, v2);
    fclose(v2);
    v4 = cJSON_Parse((const char *)v0);
    v5 = v4;
    if (!v4)
    {
      puts("config is not json file");
      free(v0);
      cJSON_Delete(0);
      v6 = cJSON_Print(Object);
      puts("[]");
      cJSON_Delete(Object);
      free(v6);
      return 1;
    }
    Var = websGetVar(v4, "mac", &byte_43AFC8);
    String = cJSON_CreateString(Var);
    cJSON_AddItemToObject(Object, "mac", String);
    v10 = websGetVar(v5, "SN", &byte_43AFC8);
    v11 = cJSON_CreateString(v10);
    cJSON_AddItemToObject(Object, "SN", v11);
  }
  v12 = cJSON_Print(Object);
  puts(v12);
  cJSON_Delete(Object);
  free(v0);
  free(v12);
  return 1;
}
