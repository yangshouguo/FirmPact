/*
 * libFuzzer harness driver for reconstructed entry: sub_4064EC
 * Contract: contract_58d920667d0a
 *
 * Entry prototype (linked from reconstruction.c):
 *     int sub_4064EC(sobj *a1, int a2);
 *
 * Original caller model (seama_file_check @ 0x406D8C):
 *     seama_file_check(char *path, int flag) {
 *         ptr = path;              // global file path -> fopen() sink
 *         sobj *v6 = sobj_new();   // structured output/error object
 *         return sub_4064EC(v6, flag);
 *     }
 *
 * This driver reconstructs that caller contract:
 *   - builds the sobj argument via sobj_new() (entry_state_init.constructor),
 *   - stores the fuzzed file path in the global `ptr`,
 *   - stores the fuzzed image_sign in the global byte_433DF0 (stdin/fgets channel),
 *   - derives the integer `flag` argument from fuzz bytes.
 *
 * Seed ABI ("path+stdin+flag" framing over the byte stream):
 *     [path bytes] NUL [image_sign bytes] NUL [flag u32 LE, optional]
 *   - path       -> global `ptr`          (primary path_traversal sink argument)
 *   - image_sign -> global byte_433DF0    (stdin / fgets channel)
 *   - flag       -> a2 argument to sub_4064EC
 * Parsing is bounded (memchr/memcpy only) and never reads past `Size`.
 *
 * Runner-injected responsibilities (NOT implemented here):
 *   - filesystem sandbox / path remapping (worker_rw + shared_ro fallback),
 *   - sink-hook runtime (fopen/rename/system/unlink rewrites),
 *   - env shim. This driver performs no direct host sink execution and adds
 *     no fixed per-testcase sink observations.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* ---- reconstructed target symbols (defined in reconstruction.c) ---- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_58d920667d0a/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct sobj sobj;

sobj *sobj_new(void);
void  sobj_del(sobj *p);
int   sub_4064EC(sobj *a1, int a2);

/* Global file path consumed by sub_4064EC / sub_4061E8 (fopen sink argument). */
extern char *ptr;
/* image_sign string (stdin / fgets target). */
extern char byte_433DF0[128];

/* ---- stdin shim (agent5_generated: set_input, push_stdin) ---- */
static const unsigned char *g_current_input;
static size_t g_current_input_size;
static size_t g_current_input_pos;

static unsigned char g_stdin_storage[8192];
static size_t g_stdin_len;

void set_input(const unsigned char *data, size_t size)
{
    g_current_input = data;
    g_current_input_size = size;
    g_current_input_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    if (size > sizeof(g_stdin_storage))
        size = sizeof(g_stdin_storage);
    if (data && size)
        memcpy(g_stdin_storage, data, size);
    g_stdin_len = size;
}

/* Model the original caller's fgets(byte_433DF0, 128, stdin) from the shim. */
static void firmfuzz_model_fgets(void)
{
    size_t i = 0;

    while (i < g_stdin_len && i < 127 &&
           g_stdin_storage[i] != '\n' &&
           g_stdin_storage[i] != '\0')
        ++i;

    memcpy(byte_433DF0, g_stdin_storage, i);
    byte_433DF0[i] = '\0';
}



#ifndef FIRMFUZZ_FS_SANDBOX_HELPER
#define FIRMFUZZ_FS_SANDBOX_HELPER
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *firmfuzz_fs_worker_id(void) {
    const char *worker = getenv("FIRMFUZZ_WORKER_ID");
    static char fallback_worker[32];
    if (worker && worker[0])
        return worker;
    snprintf(fallback_worker, sizeof(fallback_worker), "%ld", (long)getpid());
    return fallback_worker;
}

static const char *firmfuzz_fs_rw_base(void) {
    const char *base = getenv("FIRMFUZZ_FS_RW_BASE");
    return (base && base[0]) ? base : "fs_workers";
}

static const char *firmfuzz_fs_ro_base(void) {
    const char *base = getenv("FIRMFUZZ_FS_RO_BASE");
    return (base && base[0]) ? base : "fs_ro";
}

static int fs_mode_is_write(const char *mode) {
    return mode && (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+'));
}

static const char *firmfuzz_fs_map_path(const char *firmware_path,
                                        const char *mode,
                                        char *mapped,
                                        size_t mapped_size) {
    const char *write_base = firmfuzz_fs_rw_base();
    const char *read_base = firmfuzz_fs_ro_base();
    const char *base = fs_mode_is_write(mode) ? write_base : read_base;
    const char *path = firmware_path ? firmware_path : "";
    snprintf(mapped, mapped_size, "%s%s%s",
             base,
             (path[0] == '/') ? "" : "/",
             path);
    return mapped;
}

static void firmfuzz_fs_init_sandbox(void) {
    char mapped[4096];
    (void)firmfuzz_fs_worker_id();
    (void)firmfuzz_fs_map_path("/__firmfuzz_probe__", "r", mapped, sizeof(mapped));
    (void)firmfuzz_fs_map_path("/__firmfuzz_probe__", "w", mapped, sizeof(mapped));
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    char path_buf[1024];
    const uint8_t *nul;
    size_t off;
    int flag = 0;
    sobj *obj;

    set_input(Data, Size);

    /* 1. file path (argv channel) -> global `ptr` */
    nul = (const uint8_t *)memchr(Data, 0, Size);
    off = nul ? (size_t)(nul - Data) : Size;
    if (off > sizeof(path_buf) - 1)
        off = sizeof(path_buf) - 1;
    memcpy(path_buf, Data, off);
    path_buf[off] = '\0';
    ptr = path_buf;

    off = nul ? (size_t)(nul - Data) + 1 : Size;

    /* 2. image_sign (stdin / fgets channel) -> byte_433DF0 */
    if (off < Size) {
        const uint8_t *nul2 = (const uint8_t *)memchr(Data + off, 0, Size - off);
        size_t isig = nul2 ? (size_t)(nul2 - (Data + off)) : (Size - off);
        if (isig > 127)
            isig = 127;
        push_stdin(Data + off, isig);
        off = nul2 ? (size_t)(nul2 - Data) + 1 : Size;
    } else {
        push_stdin(NULL, 0);
        off = Size;
    }
    firmfuzz_model_fgets();

    /* 3. flag (a2 argument) */
    if (off + sizeof(int) <= Size)
        memcpy(&flag, Data + off, sizeof(int));

    /* 4. build the structured argument exactly as the caller does */
    obj = sobj_new();
    if (!obj)
        return 0;

    sub_4064EC(obj, flag);

    sobj_del(obj);

    /* do not retain pointers to the testcase buffer past this call */
    g_current_input = NULL;
    g_current_input_size = 0;
    g_current_input_pos = 0;

    return 0;
}
