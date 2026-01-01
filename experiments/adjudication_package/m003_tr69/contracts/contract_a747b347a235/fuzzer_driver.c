/*
 * libFuzzer harness driver for reconstructed entry: cwmpFreeSoapMemory
 *
 *   Contract : contract_a747b347a235
 *   Entry    : cwmpFreeSoapMemory (0x431664)
 *   Sink     : vsprintf (via tc_printf -> sub_444894 path)
 *
 * Entry signature (reconstructed): int cwmpFreeSoapMemory(_DWORD *a1);
 * The entry consumes a caller-built heap/stack object whose pointer fields
 * (indices 2, 3, 8, 9, 112) drive the XML-node / soap-fault free traversal.
 *
 * Seed ABI:
 *   [ env block: KEY=VALUE\0 ... \0 (empty entry ends block) ][ struct ctl ]
 *   - The env block is parsed with bounded memchr scans only.
 *   - The empty entry is consumed as exactly one NUL (off += 1).
 *   - Remaining bytes after the empty-entry NUL drive construction of the
 *     entry's argument object: each enabled pointer field receives a freshly
 *     allocated, non-aliased node tree so structural pointers stay valid
 *     while attacker-controlled fields are fuzzed.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_a747b347a235/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_a747b347a235/phase_05/agent7_fuzzer_generator/firmfuzz_env_runtime/firmfuzz_fixed_env.h"
typedef unsigned int _DWORD;

/* Reconstructed entry and reachable debug flag (enables the sink path). */
int cwmpFreeSoapMemory(_DWORD *a1);
extern unsigned char dbg_cwmp;

/* Runner-generated callable API (fixed_environment shim). */
int firmfuzz_setenv(const char *name, const char *value, int overwrite);

#define OBJ_WORDS   128   /* must cover a1[112] (index 112) */
#define NODE_WORDS  32    /* covers node[25] accessed by sub_42D748 */
#define KEY_MAX     64
#define VAL_MAX     256
#define MAX_NODES   256

/* Pointer fields the free routines dereference and/or free. */
#define SLOT_COUNT 14
static const unsigned int SLOTS[SLOT_COUNT] = {
    0, 1, 3, 4, 5, 8, 10, 11, 13, 16, 18, 20, 24, 25
};

static size_t g_node_budget;

static uint8_t next_byte(const uint8_t *sb, size_t sl, size_t *pos)
{
    if (*pos < sl)
        return sb[(*pos)++];
    return 0;
}

/*
 * Allocate a zeroed node.  Pointer slots are either NULL or freshly calloc'd
 * distinct children (never shared, never cyclic), so downstream frees cannot
 * produce harness-induced double frees.  Index 2 is a flag checked with ==1
 * (conditionally frees slot 13); it is never freed itself.
 */
static _DWORD *build_node(const uint8_t *sb,  size_t sl,  size_t *pos, intptr_t depth)
{
    _DWORD *nd;

    if (g_node_budget == 0)
        return NULL;
    g_node_budget--;

    nd = (_DWORD *)calloc(NODE_WORDS, sizeof(_DWORD));
    if (!nd)
        return NULL;

    nd[2] = next_byte(sb, sl, pos) & 1u;

    if (depth > 0) {
        size_t i;
        for (i = 0; i < SLOT_COUNT; ++i) {
            uint8_t c = next_byte(sb, sl, pos);
            if (c) {
                _DWORD *child = build_node(sb,  sl,  pos,  depth - 1);
                if (child)
                    nd[SLOTS[i]] = (_DWORD)(uintptr_t)child;
            }
        }
    }
    return nd;
}

/*
 * Bounded env-block parse.  Entries are KEY=VALUE\0; the block ends only at
 * an empty entry (\0).  When offset points at the empty entry, consume exactly
 * that one NUL so the following struct-control bytes are not shifted.
 */
static size_t parse_env_block(const uint8_t *Data, size_t Size)
{
    size_t off = 0;
    char key[KEY_MAX + 1];
    char val[VAL_MAX + 1];

    while (off < Size) {
        const uint8_t *start = Data + off;
        const uint8_t *nul = (const uint8_t *)memchr(start, 0, Size - off);

        if (!nul) {                 /* no terminator: opaque remainder */
            off = Size;
            break;
        }

        size_t len = (size_t)(nul - start);
        if (len == 0) {             /* empty entry ends the env block */
            off += 1;               /* consume exactly the one empty-entry NUL */
            break;
        }

        const uint8_t *eq = (const uint8_t *)memchr(start, '=', len);
        if (eq) {
            size_t klen = (size_t)(eq - start);
            size_t vlen = len - klen - 1;
            size_t kc = klen < KEY_MAX ? klen : KEY_MAX;
            size_t vc = vlen < VAL_MAX ? vlen : VAL_MAX;
            memcpy(key, start, kc);
            key[kc] = '\0';
            memcpy(val, eq + 1, vc);
            val[vc] = '\0';
            firmfuzz_setenv(key, val, 1);
        }
        off += len + 1;
    }
    return off;
}

static void set_env_defaults(void)
{
    firmfuzz_setenv("REQUEST_METHOD", "POST", 1);
    firmfuzz_setenv("CONTENT_TYPE", "application/x-www-form-urlencoded", 1);
    firmfuzz_setenv("CONTENT_LENGTH", "0", 1);
    firmfuzz_setenv("QUERY_STRING", "", 1);
    firmfuzz_setenv("HTTP_COOKIE", "", 1);
    firmfuzz_setenv("HTTP_SOAPACTION", "", 1);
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
    firmfuzz_env_reset_case();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    _DWORD obj[OBJ_WORDS];
    const uint8_t *sb;
    size_t sl, off, pos = 0;
    size_t i;

    static const unsigned int fields[5] = { 2, 3, 8, 9, 112 };

    /* Enable the tc_printf -> vsprintf sink path. */
    dbg_cwmp = 1;

    set_env_defaults();
    off = parse_env_block(Data, Size);

    sb = Data + off;
    sl = Size - off;

    memset(obj, 0, sizeof(obj));

    g_node_budget = MAX_NODES;
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        uint8_t c = next_byte(sb, sl, &pos);
        if (c) {
            _DWORD *node = build_node(sb,  sl,  &pos,  /*depth=*/2);
            if (node)
                obj[fields[i]] = (_DWORD)(uintptr_t)node;
        }
    }

    cwmpFreeSoapMemory(obj);

    return 0;
}
