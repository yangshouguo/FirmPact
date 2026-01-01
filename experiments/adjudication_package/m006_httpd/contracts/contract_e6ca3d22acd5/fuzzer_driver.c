/*
 * libFuzzer driver for contract_e6ca3d22acd5
 *
 * Entry function: get_wan_connect_time (0x42e13c)
 *   int __fastcall get_wan_connect_time(char *s1, int a2);
 *
 * Entry binding (runtime_api_contract): "bytes"
 *   invocation: get_wan_connect_time(Data, Size);
 *   Data -> s1  (wan-proto string, consumed via strcmp/strncmp)
 *   Size -> a2  (zero / non-zero gate; the real caller passes 1)
 *
 * Sink: strcpy (memory_corruption), observed via the runner-injected
 * sink hook runtime.  This driver only frames testcase bytes into the
 * entry arguments; it does not implement sink observation itself.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Reconstructed entry (defined in core reconstruction.c). */
extern int get_wan_connect_time(char *s1, int a2);

/* ------------------------------------------------------------------ */
/* Agent5-owned stdin byte-stream shim (agent5_generated_apis)         */
/* ------------------------------------------------------------------ */
#define FIRMFUZZ_STDIN_CAP 4096u

static unsigned char firmfuzz_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t firmfuzz_stdin_len = 0;
static size_t firmfuzz_stdin_pos = 0;

/* Store the current testcase buffer and reset the read cursor.  The
 * buffer is copied, never retained, so nothing outlives the testcase. */
void set_input(const unsigned char *data, size_t size)
{
    if (size > FIRMFUZZ_STDIN_CAP)
        size = FIRMFUZZ_STDIN_CAP;
    if (data && size)
        memcpy(firmfuzz_stdin_buf, data, size);
    firmfuzz_stdin_len = size;
    firmfuzz_stdin_pos = 0;
}

/* Append stdin bytes for reconstructed stdin consumers (bounded copy). */
void push_stdin(const unsigned char *data, size_t size)
{
    if (!data || size == 0)
        return;
    if (size > FIRMFUZZ_STDIN_CAP - firmfuzz_stdin_len)
        size = FIRMFUZZ_STDIN_CAP - firmfuzz_stdin_len;
    if (size)
        memcpy(firmfuzz_stdin_buf + firmfuzz_stdin_len, data, size);
    firmfuzz_stdin_len += size;
}

/* ------------------------------------------------------------------ */
/* Fuzz target                                                        */
/* ------------------------------------------------------------------ */
#define FIRMFUZZ_ARG_CAP 2048u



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
    char arg[FIRMFUZZ_ARG_CAP];
    size_t n;
    int a2;

    /* Initialise the stdin shim with this testcase.  This entry consumes
     * its string argument directly, so the shim is a no-op for it. */
    set_input(Data, Size);

    /* "bytes" binding: testcase bytes become the s1 string argument.
     * NUL-terminate a bounded copy so strcmp/strncmp inside the entry
     * never read past the testcase buffer (avoids harness artifacts). */
    n = Size;
    if (n > sizeof(arg) - 1)
        n = sizeof(arg) - 1;
    if (Data && n)
        memcpy(arg, Data, n);
    arg[n] = '\0';

    /* a2 gates the Connected-check branch (real caller passes 1); under
     * the "bytes" binding the testcase size is forwarded as the int arg. */
    a2 = (Size > 0x7FFFFFFFu) ? 0x7FFFFFFF : (int)Size;

    get_wan_connect_time(arg, a2);
    return 0;
}
