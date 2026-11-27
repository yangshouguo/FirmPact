/*
 * libFuzzer driver for entry sub_409274 (contract_22cd796d7ce8).
 *
 * Reconstructed taint path:
 *   sub_409274(cJSON *a1)
 *     -> websGetVar(a1, "wifiIdx", default)   (taint source: value of "wifiIdx")
 *     -> atoi(Var) -> branch ra0/rai0
 *     -> doSystem("iwpriv %s set WscGenPinCode=1", v8)  (command sink)
 *     -> getAPPIN(v8)
 *
 * Testcase framing: the raw fuzzer bytes are the "wifiIdx" value string.
 * They are installed into a freshly built cJSON object (using the
 * reconstructed cJSON helpers), which is passed to the entry exactly as the
 * real CGI caller would pass its parsed request object.
 *
 * All construction/teardown of the cJSON object is delegated to the helpers
 * defined in reconstructed_path.c; this file only frames the fuzz bytes and
 * invokes the entry. Sink execution (system / fprintf) is rewritten by the
 * runner to the shared sink-hook runtime, so no host command is executed
 * here.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Opaque cJSON view; the full layout lives in reconstructed_path.c. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_22cd796d7ce8/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct cJSON cJSON;

extern cJSON *cJSON_CreateObject(void);
extern cJSON *cJSON_CreateString(const char *string);
extern void cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
extern void cJSON_Delete(cJSON *item);

/* Entry function defined in reconstructed_path.c. */
int sub_409274(cJSON *a1);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    cJSON *obj;
    cJSON *item;
    char *wifi;

    /* Frame the fuzz bytes as a NUL-terminated "wifiIdx" value string. */
    wifi = (char *)malloc(Size + 1);
    if (!wifi)
        return 0;
    if (Size)
        memcpy(wifi, Data, Size);
    wifi[Size] = '\0';

    /* Build the parsed-request object the entry expects. */
    obj = cJSON_CreateObject();
    item = cJSON_CreateString(wifi);
    cJSON_AddItemToObject(obj, "wifiIdx", item);

    sub_409274(obj);

    cJSON_Delete(obj);
    free(wifi);

    return 0;
}
