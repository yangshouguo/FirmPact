/*
 * Reconstruction of contract_2260c0bcb02e
 * Source-to-sink path: sub_40EE28 -> getStationMAC -> sub_433A80 -> strcpy
 *
 * Reconstructed from IDA decompilation of:
 *   sub_40EE28    @ 0x40ee28  (entry)
 *   getStationMAC @ 0x433c44
 *   sub_433A80    @ 0x433a80
 *   strcpy        @ 0x44ee84  (sink, libc)
 *
 * All on-path functions are reconstructed with their real bodies; no on-path
 * function is replaced by a stub. Control flow, buffer sizes, source
 * propagation (env var -> arp lookup -> stack buffer -> strcpy) and sink
 * argument construction are preserved.
 *
 * The cJSON helpers (cJSON_CreateObject, cJSON_CreateString,
 * cJSON_AddItemToObject, cJSON_Print, cJSON_Delete) are the internal callees
 * referenced by sub_40EE28; they are reconstructed with real bodies so the
 * MAC string produced by the sink flows into the JSON node and printed output.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * Minimal cJSON object model (internal callees of sub_40EE28).
 * ------------------------------------------------------------------------- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_2260c0bcb02e/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
typedef struct cJSON {
    struct cJSON *next;
    struct cJSON *prev;
    struct cJSON *child;
    int           type;
    char         *valuestring;
    char         *string;
} cJSON;

#define cJSON_Object 6
#define cJSON_String 4

static cJSON *cJSON_New_Item(void)
{
    cJSON *node = (cJSON *)calloc(1, sizeof(cJSON));
    return node;
}

static char *cjson_strdup(const char *s)
{
    size_t len;
    char  *copy;

    if (!s)
        return NULL;
    len = strlen(s) + 1;
    copy = (char *)malloc(len);
    if (copy)
        memcpy(copy, s, len);
    return copy;
}

/* Small growable string buffer used by cJSON_Print. */
typedef struct {
    char  *buf;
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

static void cjson_sb_append_n(cjson_sb *sb, const char *s, size_t n)
{
    if (!sb->buf)
        return;
    if (sb->len + n + 1 > sb->cap) {
        size_t newcap = sb->cap;
        char  *nb;
        while (sb->len + n + 1 > newcap)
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

static void cjson_sb_append(cjson_sb *sb, const char *s)
{
    cjson_sb_append_n(sb, s, strlen(s));
}

static void cjson_sb_append_char(cjson_sb *sb, char c)
{
    cjson_sb_append_n(sb, &c, 1);
}

static void cjson_print_value(cJSON *item, cjson_sb *sb)
{
    cJSON *child;
    int    first;

    if (!item) {
        cjson_sb_append(sb, "null");
        return;
    }
    switch (item->type) {
    case cJSON_Object:
        cjson_sb_append_char(sb, '{');
        first = 1;
        child = item->child;
        while (child) {
            if (!first)
                cjson_sb_append_char(sb, ',');
            cjson_sb_append_char(sb, '"');
            cjson_sb_append(sb, child->string ? child->string : "");
            cjson_sb_append(sb, "\":");
            cjson_print_value(child, sb);
            first = 0;
            child = child->next;
        }
        cjson_sb_append_char(sb, '}');
        break;
    case cJSON_String:
        cjson_sb_append_char(sb, '"');
        cjson_sb_append(sb, item->valuestring ? item->valuestring : "");
        cjson_sb_append_char(sb, '"');
        break;
    default:
        cjson_sb_append(sb, "null");
        break;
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
    if (item) {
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
    if (!child) {
        object->child = item;
    } else {
        while (child->next)
            child = child->next;
        child->next = item;
        item->prev = child;
    }
}

void cJSON_Delete(cJSON *c)
{
    cJSON *next;

    while (c) {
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

/* ---------------------------------------------------------------------------
 * sub_433A80 @ 0x433a80
 * Parses /proc/net/arp; on a match for the given station IP it copies the
 * remote MAC (field 4) into the caller-supplied buffer via strcpy (sink).
 * ------------------------------------------------------------------------- */
int sub_433A80(char *a1, char *a2)
{
    FILE *v4;            // FILE * of /proc/net/arp
    char  v6[256];       // [sp+20h]  line buffer
    char  v7[40];        // [sp+120h] IP field
    char  v8[8];         // [sp+148h] flags field
    char  v9[32];        // [sp+150h] MAC field

    v4 = fopen("/proc/net/arp", "r");
    if (!v4)
        return puts("no proc fs mounted!");

    /* default MAC written into the output buffer */
    strcpy(a2, "00:00:00:00:00:00");

    /* skip the header line */
    fgets(v6, 256, v4);
    while (fgets(v6, 256, v4)) {
        sscanf(v6, "%s %s %s %s", v7, &v7[32], v8, v9);
        if (strtoul(v8, 0, 16) && !strcmp(a1, v7)) {
            /* sink: copy the matched MAC into the caller's buffer */
            strcpy(a2, v9);
            return fclose(v4);
        }
    }
    return fclose(v4);
}

/* ---------------------------------------------------------------------------
 * getStationMAC @ 0x433c44
 * Thin wrapper: forwards both arguments to sub_433A80.
 * ------------------------------------------------------------------------- */
int getStationMAC(char *a1, char *a2)
{
    return sub_433A80(a1, a2);
}

/* ---------------------------------------------------------------------------
 * sub_40EE28 @ 0x40ee28  (entry)
 * Reads the station IP from the environment (stationIp, falling back to
 * REMOTE_ADDR), resolves the MAC, and emits it as a JSON object.
 * ------------------------------------------------------------------------- */
int sub_40EE28(void)
{
    cJSON *Object;       // $s1  cJSON object
    char  *v1;           // $v0  station IP string
    cJSON *String;       // $v0  cJSON string node
    char  *v3;           // $v0  printed JSON
    char   v5[36];       // [sp+18h] BYREF  MAC output buffer

    memset(v5, 0, 32);
    Object = cJSON_CreateObject();

    v1 = firmfuzz_getenv("stationIp");
    if (!v1)
        v1 = firmfuzz_getenv("REMOTE_ADDR");

    getStationMAC(v1, v5);

    String = cJSON_CreateString(v5);
    cJSON_AddItemToObject(Object, "stationMac", String);

    v3 = cJSON_Print(Object);
    puts(v3);

    cJSON_Delete(Object);
    free(v3);
    return 1;
}
