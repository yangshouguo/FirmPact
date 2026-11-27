/*
 * libFuzzer driver for reconstructed entry sub_409758.
 *
 * Entry binding (custom style): int sub_409758(cJSON *a1);
 *
 * The entry is a CGI handler that reads the JSON field "wifiIdx" via
 * websGetVar(a1, "wifiIdx", &word_43908C).  websGetVar contains the only
 * on-path sprintf sink (valueint -> "%d" formatting, plus a puts() of the
 * cJSON_Print buffer).  The bounded source-to-sink path is:
 *
 *   fuzz bytes -> cJSON "wifiIdx" node -> websGetVar -> atoi / sprintf sink
 *
 * This driver links against reconstructed.c (the core source).  It only
 * declares the entry and the cJSON helpers that reconstructed.c exports;
 * cJSON_New_Item is static there, so the Number-node variant below builds
 * the node directly from the matching struct layout.
 *
 * The fuzz bytes frame the "wifiIdx" value:
 *   byte 0 selects the node mode (0..3); remaining bytes are the payload.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Reconstructed type/entry declarations (symbols live in reconstructed.c) */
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

enum {
    cJSON_False  = 0,
    cJSON_True   = 1,
    cJSON_NULL   = 2,
    cJSON_Number = 3,
    cJSON_String = 4,
    cJSON_Array  = 5,
    cJSON_Object = 6
};

/* Entry (decompiled registered CGI handler, no callers). */
int sub_409758(cJSON *a1);

/* cJSON helpers reconstructed in reconstructed.c (non-static, linkable). */
cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateString(const char *string);
void   cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
void   cJSON_Delete(cJSON *item);

/* ------------------------------------------------------------------ */
/* Small bounded helpers                                               */
/* ------------------------------------------------------------------ */

static char *firmfuzz_nul_copy(const uint8_t *data, size_t size)
{
    char *s;

    s = (char *)malloc(size + 1);
    if (!s)
        return NULL;
    if (size)
        memcpy(s, data, size);
    s[size] = '\0';
    return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_set_current_input((const unsigned char *)data, size);
    cJSON *obj;
    cJSON *node;
    size_t mode;
    const uint8_t *payload;
    size_t plen;

    obj = cJSON_CreateObject();
    if (!obj) {
        /* Exercise the NULL-input path through websGetVar's default branch. */
        sub_409758(NULL);
        return 0;
    }

    mode = (size > 0) ? ((size_t)data[0] % 4u) : 3u;
    payload = (size > 0) ? (data + 1) : data;
    plen = (size > 0) ? (size - 1) : 0;

    switch (mode) {
    case 0: {
        /* String value: attacker bytes -> websGetVar -> atoi. */
        char *s = firmfuzz_nul_copy(payload, plen);
        if (s) {
            node = cJSON_CreateString(s);
            free(s);
            if (node)
                cJSON_AddItemToObject(obj, "wifiIdx", node);
        }
        break;
    }
    case 1: {
        /* Number node: reaches websGetVar's sprintf("%d", valueint) sink. */
        char *s = firmfuzz_nul_copy(payload, plen);
        int val = s ? atoi(s) : 0;
        free(s);
        node = (cJSON *)calloc(1, sizeof(cJSON));
        if (node) {
            node->type = cJSON_Number;
            node->valueint = val;
            cJSON_AddItemToObject(obj, "wifiIdx", node);
        }
        break;
    }
    case 2: {
        /* Number node with raw little-endian int (large/negative values). */
        int val = 0;
        size_t n = plen < sizeof(val) ? plen : sizeof(val);
        if (n)
            memcpy(&val, payload, n);
        node = (cJSON *)calloc(1, sizeof(cJSON));
        if (node) {
            node->type = cJSON_Number;
            node->valueint = val;
            cJSON_AddItemToObject(obj, "wifiIdx", node);
        }
        break;
    }
    default: {
        /* Empty object: exercises websGetVar's default-value return path. */
        break;
    }
    }

    sub_409758(obj);
    cJSON_Delete(obj);
    return 0;
}
