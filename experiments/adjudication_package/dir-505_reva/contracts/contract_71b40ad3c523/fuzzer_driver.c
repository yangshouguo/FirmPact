/*
 * LibFuzzer driver for reconstructed entry: check_dws_cookie @ 0x414ebc
 *
 * Entry ABI (MIPS o32 32-bit reconstruction):
 *   int check_dws_cookie(int a1, int a2);
 *
 *   a2 -> request/connection context. Offsets the entry consumes:
 *       +132  uint16  version (2 => inet_ntop(AF_INET,  a2+136),
 *                              10 => inet_ntop(AF_INET6, a2+140))
 *       +136  4 bytes   IPv4 address
 *       +140  16 bytes  IPv6 address
 *       +260  char**    URI pointer-pointer: **(char***)(a2+260) is the URI
 *       +300  ptr       header-array pointer (Cookie lookup; empty -> not found)
 *
 *   a1 -> passed through to check_access(), whose body does (void)a1.
 *
 * Testcase framing (explicit, little-endian):
 *   bytes[0..1]   version (uint16 LE)       -> ctx+132
 *   bytes[2..5]   IPv4 address (4 bytes)    -> ctx+136
 *   bytes[6..21]  IPv6 address (16 bytes)   -> ctx+140
 *   bytes[22..N]  URI payload               -> URI = "/usb_dev" + payload
 *
 * The "/usb_dev" prefix is forced so strncmp() passes and the strcpy()
 * sink (URI -> s[1024]) and the "?uid=" -> dest[4] sink are reachable;
 * payload length/content are fully attacker controlled (memory_corruption).
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int check_dws_cookie(int a1, int a2);

/* ------------------------------------------------------------------ */
/* agent5-generated stdin shim                                         */
/* ------------------------------------------------------------------ */
static const unsigned char *g_stdin_buf;
static size_t g_stdin_size;
static size_t g_stdin_cursor;

void set_input(const unsigned char *data, size_t size)
{
    g_stdin_buf = data;
    g_stdin_size = size;
    g_stdin_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
    /* Replace semantics (no persistent stdin consumer in this entry). */
    g_stdin_buf = data;
    g_stdin_size = size;
    g_stdin_cursor = 0;
}

#define CTX_SIZE  320u
#define HDR_SIZE  22u
#define PREFIX    "/usb_dev"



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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    firmfuzz_fs_init_sandbox();
    set_input(data, size);

    /* ---- a2 : request/connection context (flat 320-byte buffer) ---- */
    unsigned char *ctx = (unsigned char *)calloc(1, CTX_SIZE);
    if (!ctx)
        return 0;

    /* version @ +132 */
    if (size >= 2) {
        uint16_t ver = (uint16_t)((uint16_t)data[0] | ((uint16_t)data[1] << 8));
        memcpy(ctx + 132, &ver, sizeof(ver));
    }

    /* IPv4 @ +136 */
    if (size >= 6)
        memcpy(ctx + 136, data + 2, 4);

    /* IPv6 @ +140 */
    if (size >= 22)
        memcpy(ctx + 140, data + 6, 16);

    /* header array @ +300 : empty (count==0) -> Cookie lookup => not found */
    uint32_t *hdrs = (uint32_t *)calloc(1, 6 * sizeof(uint32_t));
    if (!hdrs) {
        free(ctx);
        return 0;
    }
    memcpy(ctx + 300, &hdrs, sizeof(hdrs));

    /* URI = "/usb_dev" + payload, NUL-terminated */
    size_t payload_len = (size > HDR_SIZE) ? (size - HDR_SIZE) : 0;
    char *uri = (char *)malloc(8 + payload_len + 1);
    if (!uri) {
        free(hdrs);
        free(ctx);
        return 0;
    }
    memcpy(uri, PREFIX, 8);
    if (payload_len)
        memcpy(uri + 8, data + HDR_SIZE, payload_len);
    uri[8 + payload_len] = '\0';

    /* two-level URI indirection: **(char ***)(ctx + 260) == uri */
    char **uri_pp = (char **)malloc(sizeof(char *));
    if (!uri_pp) {
        free(uri);
        free(hdrs);
        free(ctx);
        return 0;
    }
    *uri_pp = uri;
    memcpy(ctx + 260, &uri_pp, sizeof(uri_pp));

    /* a1 : dummy request buffer; the entry only forwards it to
     * check_access(), whose body does (void)a1. Sized to cover the
     * caller-modeled field at a1+660 (never read by the entry itself). */
    unsigned char *a1 = (unsigned char *)calloc(1, 700);
    if (!a1) {
        free(uri_pp);
        free(uri);
        free(hdrs);
        free(ctx);
        return 0;
    }

    /* MIPS o32 ABI: pointer parameters are reconstructed as 32-bit ints. */
    check_dws_cookie((int)(intptr_t)a1, (int)(intptr_t)ctx);

    free(a1);
    free(uri_pp);
    free(uri);
    free(hdrs);
    free(ctx);

    /* Do not retain testcase pointers after return. */
    g_stdin_buf = NULL;
    g_stdin_size = 0;
    g_stdin_cursor = 0;
    return 0;
}
