/*
 * Reconstructed source-to-sink path.
 *
 * contract_id : contract_22cd796d7ce8
 * entry       : sub_409274 (0x409274)
 * sink        : doSystem (0x44ed58)
 * closure     : websGetVar (0x432798), getAPPIN (0x432ec4)
 *
 * Path: sub_409274 -> websGetVar (wifiIdx source)
 *                    -> doSystem (command sink)
 *                    -> getAPPIN
 *
 * Layouts, control flow, branch order and sink-argument construction are
 * preserved from the IDA decompile of each function.  doSystem has no
 * decompile export (external, "decompile returned None"); its body below is
 * reconstructed from its ABI/use evidence -- a printf-style variadic command
 * executor whose endpoint is system(), reached by the recovered callsite
 * doSystem("iwpriv %s set WscGenPinCode=1", (const char *)v8).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>

/* ------------------------------------------------------------------ */
/* Globals referenced by the reconstructed path                        */
/* ------------------------------------------------------------------ */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_22cd796d7ce8/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
char word_43908C[2];   /* missing-variable / default value slot          */
char byte_43AFC8;      /* empty-string sentinel                          */
char unk_44EBB0[32];   /* scratch buffer used for numeric formatting     */

/* ------------------------------------------------------------------ */
/* Minimal cJSON view (field offsets 0x0C/0x10/0x14 == idx 3/4/5)      */
/* ------------------------------------------------------------------ */
typedef struct cJSON {
    struct cJSON *next;        /* +0x00 */
    struct cJSON *prev;        /* +0x04 */
    struct cJSON *child;       /* +0x08 */
    int type;                  /* +0x0C  ObjectItem[3] */
    char *valuestring;         /* +0x10  ObjectItem[4] */
    int valueint;              /* +0x14  ObjectItem[5] */
    double valuedouble;        /* +0x18 */
    char *string;              /* +0x20 */
} cJSON;

extern cJSON *cJSON_GetObjectItem(const cJSON *object, const char *string);
extern cJSON *cJSON_CreateObject(void);
extern cJSON *cJSON_CreateString(const char *string);
extern void cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
extern char *cJSON_Print(cJSON *item);
extern void cJSON_Delete(cJSON *item);

extern void _assert(const char *cond, const char *file, int line, const char *func);

/* ------------------------------------------------------------------ */
/* Sink: doSystem (0x44ed58)                                           */
/* ------------------------------------------------------------------ */
int doSystem(const char *fmt, ...)
{
    char cmd[1024];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);

    return sink_hook_system(cmd);
}

/* ------------------------------------------------------------------ */
/* Taint closure: websGetVar (0x432798)                                */
/* ------------------------------------------------------------------ */
char *websGetVar(cJSON *a1, const char *a2, char *a3)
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
            return (char *)&word_43908C;
        }
    }

    return a3;
}

/* ------------------------------------------------------------------ */
/* Taint closure: getAPPIN (0x432ec4)                                  */
/* ------------------------------------------------------------------ */
int getAPPIN(char *a1)
{
    int v2;             /* $s0 */
    struct {
        char ifname[16]; /* [sp+18h] v4 */
        int *ptr;        /* [sp+28h] v5 */
        short len;       /* [sp+2Ch] v6 */
        short cmd;       /* [sp+2Eh] v7 */
    } v4;
    int v8;             /* [sp+38h] BYREF */

    v8 = 0;
    v2 = socket(2, 1, 0);
    strcpy(v4.ifname, a1);
    v4.len = 4;
    v4.ptr = &v8;
    v4.cmd = 1874;
    if (ioctl(v2, 35822, &v4) == -1)
        puts("ioctl error");
    close(v2);
    return v8;
}

/* ------------------------------------------------------------------ */
/* Entry: sub_409274 (0x409274)                                        */
/* ------------------------------------------------------------------ */
int sub_409274(cJSON *a1)
{
    char *Var;      /* $v0 */
    int APPIN;      /* $v0 */
    cJSON *Object;  /* $s1 */
    cJSON *String;  /* $v0 */
    char *v6;       /* $s0 */
    int v8[2];      /* [sp+18h] BYREF : interface name */
    char v9[68];    /* [sp+20h] BYREF : formatted pin  */

    v8[0] = 0;
    v8[1] = 0;
    memset(v9, 0, 64);

    Var = websGetVar(a1, "wifiIdx", (char *)&word_43908C);
    if (atoi(Var) == 1)
        strcpy((char *)v8, "rai0");
    else
        strcpy((char *)v8, "ra0");

    doSystem("iwpriv %s set WscGenPinCode=1", (const char *)v8);

    APPIN = getAPPIN((char *)v8);
    sprintf(v9, "%08d", APPIN);

    Object = cJSON_CreateObject();
    String = cJSON_CreateString(v9);
    cJSON_AddItemToObject(Object, "wscPin", String);
    v6 = cJSON_Print(Object);
    puts(v6);
    cJSON_Delete(Object);
    free(v6);

    return 1;
}

/* ------------------------------------------------------------------ */
/* Self-contained reconstructed bodies for the cJSON helpers and       */
/* _assert used by the contract path.  Field layout matches the cJSON  */
/* view declared above, and the type constants follow the legacy cJSON */
/* numbering the decompiled websGetVar relies on (0=False, 1=True,     */
/* 2=NULL, 3=Number, 4=String, 5=Array, 6=Object).                     */
/* ------------------------------------------------------------------ */
enum {
    cJSON_False  = 0,
    cJSON_True   = 1,
    cJSON_NULL   = 2,
    cJSON_Number = 3,
    cJSON_String = 4,
    cJSON_Array  = 5,
    cJSON_Object = 6
};

static char *cjson_strdup(const char *str)
{
    size_t len;
    char *copy;

    if (!str)
        return 0;
    len = strlen(str);
    copy = (char *)malloc(len + 1);
    if (!copy)
        return 0;
    memcpy(copy, str, len + 1);
    return copy;
}

static cJSON *cJSON_New_Item(void)
{
    cJSON *node = (cJSON *)calloc(1, sizeof(cJSON));
    return node;
}

void _assert(const char *condition, const char *file, int line, const char *function)
{
    fprintf(stderr, "Assertion failed: %s (%s:%d) in %s\n",
            condition ? condition : "", file ? file : "", line,
            function ? function : "");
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

static int cjson_append(char **buf, size_t *len, size_t *cap, const char *s)
{
    size_t slen = strlen(s);
    size_t need = *len + slen + 1;

    if (need > *cap)
    {
        size_t ncap = *cap ? *cap : 64;
        char *nbuf;

        while (ncap < need)
            ncap *= 2;
        nbuf = (char *)realloc(*buf, ncap);
        if (!nbuf)
            return -1;
        *buf = nbuf;
        *cap = ncap;
    }
    memcpy(*buf + *len, s, slen);
    *len += slen;
    (*buf)[*len] = '\0';
    return 0;
}

static int cjson_print_value(cJSON *item, char **buf, size_t *len, size_t *cap)
{
    if (!item)
        return cjson_append(buf, len, cap, "null");

    switch (item->type)
    {
    case cJSON_False:
        return cjson_append(buf, len, cap, "false");
    case cJSON_True:
        return cjson_append(buf, len, cap, "true");
    case cJSON_NULL:
        return cjson_append(buf, len, cap, "null");
    case cJSON_Number:
    {
        char num[64];
        snprintf(num, sizeof(num), "%d", item->valueint);
        return cjson_append(buf, len, cap, num);
    }
    case cJSON_String:
        if (cjson_append(buf, len, cap, "\"") != 0)
            return -1;
        if (cjson_append(buf, len, cap, item->valuestring ? item->valuestring : "") != 0)
            return -1;
        return cjson_append(buf, len, cap, "\"");
    case cJSON_Object:
    {
        cJSON *c;
        int first = 1;

        if (cjson_append(buf, len, cap, "{") != 0)
            return -1;
        for (c = item->child; c; c = c->next)
        {
            if (!first && cjson_append(buf, len, cap, ",") != 0)
                return -1;
            first = 0;
            if (cjson_append(buf, len, cap, "\"") != 0)
                return -1;
            if (cjson_append(buf, len, cap, c->string ? c->string : "") != 0)
                return -1;
            if (cjson_append(buf, len, cap, "\":") != 0)
                return -1;
            if (cjson_print_value(c, buf, len, cap) != 0)
                return -1;
        }
        return cjson_append(buf, len, cap, "}");
    }
    case cJSON_Array:
    {
        cJSON *c;
        int first = 1;

        if (cjson_append(buf, len, cap, "[") != 0)
            return -1;
        for (c = item->child; c; c = c->next)
        {
            if (!first && cjson_append(buf, len, cap, ",") != 0)
                return -1;
            first = 0;
            if (cjson_print_value(c, buf, len, cap) != 0)
                return -1;
        }
        return cjson_append(buf, len, cap, "]");
    }
    default:
        return cjson_append(buf, len, cap, "null");
    }
}

char *cJSON_Print(cJSON *item)
{
    char *buf = 0;
    size_t len = 0;
    size_t cap = 0;

    if (cjson_print_value(item, &buf, &len, &cap) != 0)
    {
        free(buf);
        return 0;
    }
    return buf;
}
