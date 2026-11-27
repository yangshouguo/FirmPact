/* =====================================================================
 * libFuzzer driver for reconstructed entry sub_40FDC4
 * contract_673b55e3df4f (m005_cgibin)
 *
 * Entry binding (runtime_api_contract):
 *   function   : sub_40FDC4
 *   style      : argc_argv
 *   invocation : sub_40FDC4(argc, argv)
 *   prototype  : int sub_40FDC4(const char *a1, const char *a2)
 *
 * Input channel (firmware_state_model): bytes (unknown external input).
 * The entry's socket receive path (usock_recv_timed -> recv) is fed by the
 * current testcase through the agent5-generated usock_recv shim.
 *
 * Sink observation is performed by the runner: system/printf/sendto/unlink/
 * connect call sites in the reconstructed source are rewritten to the shared
 * sink-hook runtime, so no fixed sink reporting lives in this driver.
 * ===================================================================== */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>

/* ------------------------------------------------------------------ */
/* agent5-generated socket-input shims (contract prototypes)           */
/* ------------------------------------------------------------------ */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_673b55e3df4f/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
void set_input(const unsigned char *data, size_t size);
int usock_recv(int fd, void *buf, int len, int flags);

/* ------------------------------------------------------------------ */
/* private low-level socket shims used by the reconstructed entry      */
/* ------------------------------------------------------------------ */
static ssize_t fuzz_send(int fd, const void *buf, size_t len, int flags);
static int fuzz_select(int nfds, fd_set *rfds, fd_set *wfds,
                       fd_set *efds, struct timeval *tv);
static unsigned int fuzz_sleep(unsigned int seconds);

/*
 * Redirect the reconstructed entry's low-level socket I/O so the receive
 * path is driven deterministically by the current testcase rather than a
 * real peer daemon:
 *   recv   -> usock_recv   (agent5-generated shim: drains the testcase)
 *   send   -> fuzz_send    (report success so the entry proceeds)
 *   select -> fuzz_select  (report the socket as readable)
 *   sleep  -> fuzz_sleep   (no-op, avoid per-testcase stalls on retry loops)
 *
 * connect / system / printf / sendto / unlink are rewritten by the runner
 * to the shared sink-hook runtime and are intentionally left untouched here.
 */
#define recv usock_recv
#define send fuzz_send
#define select fuzz_select
#define sleep fuzz_sleep

/* ------------------------------------------------------------------ */
/* reconstructed core source (single translation unit so the macros    */
/* above apply to the entry's socket I/O)                              */
/* ------------------------------------------------------------------ */
#include "../../phase_03/core_sources/sub_40FDC4.c"

#undef recv
#undef send
#undef select
#undef sleep

/* ===================================================================== */
/* agent5-generated shim definitions                                     */
/* ===================================================================== */

static const unsigned char *g_fuzz_data;
static size_t g_fuzz_size;
static size_t g_fuzz_cursor;

void set_input(const unsigned char *data, size_t size)
{
    g_fuzz_data = data;
    g_fuzz_size = size;
    g_fuzz_cursor = 0;
}

int usock_recv(int fd, void *buf, int len, int flags)
{
    size_t avail;
    size_t n;

    (void)fd;
    (void)flags;

    if (!g_fuzz_data || g_fuzz_cursor >= g_fuzz_size)
        return 0;

    avail = g_fuzz_size - g_fuzz_cursor;
    n = ((size_t)len < avail) ? (size_t)len : avail;
    if (n > 0)
        memcpy(buf, g_fuzz_data + g_fuzz_cursor, n);
    g_fuzz_cursor += n;
    return (int)n;
}

static ssize_t fuzz_send(int fd, const void *buf, size_t len, int flags)
{
    (void)fd;
    (void)buf;
    (void)flags;
    return (ssize_t)len;
}

static int fuzz_select(int nfds, fd_set *rfds, fd_set *wfds,
                       fd_set *efds, struct timeval *tv)
{
    (void)nfds;
    (void)rfds;
    (void)wfds;
    (void)efds;
    (void)tv;
    return 1; /* pretend at least one fd is readable */
}

static unsigned int fuzz_sleep(unsigned int seconds)
{
    (void)seconds;
    return 0;
}

/* ===================================================================== */
/* argv construction (argc_argv entry style)                             */
/* ===================================================================== */

#define FIRMFUZZ_MAX_ARGS 8
#define FIRMFUZZ_MAX_ARG_LEN 128

static char g_arg_storage[FIRMFUZZ_MAX_ARGS][FIRMFUZZ_MAX_ARG_LEN];

static int firmfuzz_is_sep(unsigned char c)
{
    return c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static int firmfuzz_build_argv(const uint8_t *data, size_t size)
{
    size_t i = 0;
    int n = 0;

    while (i < size && n < FIRMFUZZ_MAX_ARGS)
    {
        size_t start;
        size_t len;

        while (i < size && firmfuzz_is_sep(data[i]))
            i++;
        if (i >= size)
            break;

        start = i;
        while (i < size && !firmfuzz_is_sep(data[i]))
            i++;
        len = i - start;
        if (len >= FIRMFUZZ_MAX_ARG_LEN)
            len = FIRMFUZZ_MAX_ARG_LEN - 1;
        memcpy(g_arg_storage[n], data + start, len);
        g_arg_storage[n][len] = '\0';
        n++;
    }
    return n;
}

/* ===================================================================== */
/* libFuzzer entry point                                                 */
/* ===================================================================== */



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
    const char *argc_str;
    const char *argv_str;
    int nargs;

    /* 1. The whole testcase is the socket receive stream. */
    set_input(Data, Size);

    /*
     * 2. Build the two entry arguments from bounded testcase bytes.
     *    The reconstructed signature is (const char *a1, const char *a2);
     *    both parameters are consumed as C strings (SOAP service name and
     *    namespace). Per entry_binding the invocation is
     *    "sub_40FDC4(argc, argv)"; here "argc"/"argv" are the two
     *    fuzz-derived string arguments supplied to that invocation.
     */
    nargs = firmfuzz_build_argv(Data, Size);
    argc_str = (nargs > 0) ? g_arg_storage[0] : "upnp:gdi";
    argv_str = (nargs > 1) ? g_arg_storage[1]
                           : "urn:schemas-upnp-org:service:WANIPConnection:1";

    /* 3. Invoke the reconstructed entry. */
    sub_40FDC4(argc_str, argv_str);

    return 0;
}
