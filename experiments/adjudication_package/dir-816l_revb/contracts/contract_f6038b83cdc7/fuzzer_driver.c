/*
 * libFuzzer driver for reconstructed firmware entry `wfanotify_main`.
 *
 *   entry : wfanotify_main (argc/argv style)
 *   sink  : strcpy(ev.dest, dword_439124)  -- 17-byte stack `dest` receives
 *           the attacker controlled `-m` MAC string (argv_path input channel).
 *
 * Testcase framing (harness_seed_abi):
 *   argv_path  : argv is always built as  [ "wfanotify", "-m", <MAC> ]
 *                where <MAC> is the raw testcase bytes (bounded copy, NUL
 *                terminated).  A MAC longer than the 17-byte `ev.dest` buffer
 *                overflows the contiguous stack event record -> strcpy sink.
 *   stdin      : set_input(Data, Size) registers the raw testcase as the
 *                stdin/socket byte stream consumed by the agent5_generated
 *                shims (set_input / push_stdin / usock_recv).
 *
 * The reconstructed source (wfanotify_recon.c) is compiled in the same link
 * unit and provides the entry, the firmware globals, and the sink (strcpy).
 */

#define _GNU_SOURCE

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* reconstructed firmware globals (defined in wfanotify_recon.c)       */
/* ------------------------------------------------------------------ */
extern char        *dword_439120;   /* -f input file                    */
extern char        *dword_439124;   /* -m MAC address string (sink src) */
extern char        *dword_43912C;   /* -o output file                   */
extern char        *dword_439128;   /* -r root node                     */
extern signed char  byte_4371B0;    /* -t type                          */

/* entry prototype (matches reconstructed definition) */
int wfanotify_main(int a1, char *const *a2);

/* ------------------------------------------------------------------ */
/* agent5_generated stdin/socket byte-stream shims                     */
/* ------------------------------------------------------------------ */
#define FIRMFUZZ_STREAM_CAP 16384u

static unsigned char g_stream[FIRMFUZZ_STREAM_CAP];
static size_t g_stream_len;
static size_t g_stream_pos;

/* Store the current testcase buffer (bounded copy) and reset the cursor. */
void set_input(const unsigned char *data, size_t size)
{
    size_t n = size;
    if (n > FIRMFUZZ_STREAM_CAP)
        n = FIRMFUZZ_STREAM_CAP;
    if (n != 0 && data != 0)
        memcpy(g_stream, data, n);
    g_stream_len = n;
    g_stream_pos = 0;
}

/* Append stdin bytes using bounded copies only. */
void push_stdin(const unsigned char *data, size_t size)
{
    size_t room;
    size_t n;

    if (data == 0 || size == 0)
        return;
    room = FIRMFUZZ_STREAM_CAP - g_stream_len;
    n = size;
    if (n > room)
        n = room;
    if (n == 0)
        return;
    memcpy(g_stream + g_stream_len, data, n);
    g_stream_len += n;
}

/* Copy at most len bytes from the cursor and advance; 0 at EOF. */
int usock_recv(int fd, void *buf, int len, int flags)
{
    size_t remain;
    size_t n;

    (void)fd;
    (void)flags;
    if (buf == 0 || len <= 0)
        return 0;
    if (g_stream_pos >= g_stream_len)
        return 0;
    remain = g_stream_len - g_stream_pos;
    n = remain < (size_t)len ? remain : (size_t)len;
    memcpy(buf, g_stream + g_stream_pos, n);
    g_stream_pos += n;
    return (int)n;
}

/* ------------------------------------------------------------------ */
/* testcase framing                                                    */
/* ------------------------------------------------------------------ */
#define FIRMFUZZ_MAC_CAP 4096u
static char g_mac_buf[FIRMFUZZ_MAC_CAP];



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
    size_t maclen;

    /* reset reconstructed firmware globals to their zero-initial state */
    dword_439120 = 0;
    dword_439124 = 0;
    dword_43912C = 0;
    dword_439128 = 0;
    byte_4371B0  = 0;

    /* reset getopt() state between testcases */
    optind = 1;
    optarg = 0;
    opterr = 0;

    /* register the raw testcase as the stdin/socket byte stream */
    set_input(Data, Size);

    /* build argv:  wfanotify -m <fuzzed MAC string> */
    maclen = Size;
    if (maclen >= FIRMFUZZ_MAC_CAP)
        maclen = FIRMFUZZ_MAC_CAP - 1;
    if (maclen != 0 && Data != 0)
        memcpy(g_mac_buf, Data, maclen);
    g_mac_buf[maclen] = '\0';

    {
        char *argv[8];
        int argc = 0;

        argv[argc++] = (char *)"wfanotify";
        argv[argc++] = (char *)"-m";
        argv[argc++] = g_mac_buf;
        argv[argc]   = 0;

        wfanotify_main(argc, argv);
    }

    return 0;
}
