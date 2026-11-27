/*
 * libFuzzer harness for reconstructed entry function sub_409900.
 *
 *   entry : sub_409900   (int sub_409900(cJSON *a1))
 *   sink  : sprintf      (inside websGetVar, reached via the "wifiIdx"
 *                         cJSON_Number path)
 *
 * The entry is a CGI handler whose first argument is the parsed request
 * object.  sub_409900 calls websGetVar(a1, "wifiIdx", default), which does
 * cJSON_GetObjectItem(a1, "wifiIdx") and then, for a cJSON_Number node,
 * formats valueint with sprintf("%d", ...) into the 32-byte scratch buffer
 * unk_44EBB0; the resulting string is then fed to atoi().
 *
 * Seed ABI (testcase byte framing):
 *   Data[0] & 1  == 0  -> "wifiIdx" node is a cJSON_Number whose valueint is
 *                         the little-endian int in Data[1..4] (0-padded).
 *                         This is the path that reaches the sprintf sink.
 *   Data[0] & 1  == 1  -> "wifiIdx" node is a cJSON_String whose valuestring
 *                         is the NUL-terminated remainder Data[1..Size-1].
 *
 * No environment variables, argv, stdin, or socket channels are modeled by
 * the firmware state model, and the runtime API contract exposes no callable
 * firmware runtime APIs to this harness.  The input object tree is allocated
 * per testcase and freed after the entry returns.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

/* Forward declaration of the reconstructed cJSON object type.  The harness
 * only treats pointers to it opaquely; all node construction goes through the
 * reconstructed core's exported constructors, so no field layout is assumed
 * here. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_a9b99b4ea9c9/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct cJSON cJSON;

/* cJSON API provided by the reconstructed core source (reconstruction.c). */
cJSON *cJSON_CreateObject(void);
cJSON *cJSON_CreateString(const char *string);
cJSON *cJSON_CreateNumber(double num);
void   cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
void   cJSON_Delete(cJSON *item);

/* Entry function under test (defined in reconstruction.c). */
int sub_409900(cJSON *a1);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    cJSON  *root;
    cJSON  *item;
    int     is_number;
    int     num;
    char   *s;
    size_t  n;

    /* Bound the structured input; the entry only inspects one small node. */
    if (Size > 4096)
        Size = 4096;

    root = cJSON_CreateObject();
    if (!root)
        return 0;

    if (Size == 0) {
        num = 0;
        is_number = 1;
    } else {
        is_number = (int)(Data[0] & 1u);
        if (Size >= 5) {
            num = (int)(((uint32_t)Data[1] << 0) |
                        ((uint32_t)Data[2] << 8) |
                        ((uint32_t)Data[3] << 16) |
                        ((uint32_t)Data[4] << 24));
        } else if (Size >= 2) {
            num = (int)Data[1];
        } else {
            num = 0;
        }
    }

    if (is_number) {
        item = cJSON_CreateNumber((double)num);
    } else {
        n = (Size > 0) ? (Size - 1) : 0;
        s = (char *)malloc(n + 1);
        if (!s) {
            cJSON_Delete(root);
            return 0;
        }
        if (n)
            memcpy(s, Data + 1, n);
        s[n] = '\0';
        item = cJSON_CreateString(s);
        free(s);
    }

    if (!item) {
        cJSON_Delete(root);
        return 0;
    }

    cJSON_AddItemToObject(root, "wifiIdx", item);

    (void)sub_409900(root);

    cJSON_Delete(root);
    return 0;
}
