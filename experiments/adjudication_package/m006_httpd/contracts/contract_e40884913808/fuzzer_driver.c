/*
 * LLVMFuzzerTestOneInput driver for entry sub_4260D0 (contract_e40884913808).
 *
 * Reconstructed entry signature:
 *     void *sub_4260D0(int a1, const char *a2);
 *   a1 : mode selector. 1 = "TX bytes:", 2 = "RX bytes:", any other value
 *        falls through to the LABEL_6 early-return path.
 *   a2 : interface name. Flows into
 *        snprintf(cmd, "ifconfig %s > /var/misc/bytes.txt", a2); system(cmd);
 *
 * Source-to-sink path:
 *   sub_4260D0 -> fopen("/var/misc/bytes.txt","rb") -> fread -> strstr(token)+9
 *              -> strchr('(') -> memcpy(&p_byte_bytes, v10, v11 - v10)
 *   The memcpy length is not bounded by the 0x21-byte destination; the
 *   reconstructed body is preserved so sanitizers observe the overflow.
 *
 * The filesystem fixture /var/misc/bytes.txt is an immutable shared-ro fixture
 * (firmware_state_model: fuzzable=false); the runner-injected filesystem
 * sandbox and sink hooks resolve fopen/system.  This driver does not write the
 * fixture: the fuzzed inputs are the mode selector and the interface name.
 *
 * Harness seed ABI (explicit, simple framing):
 *   byte[0]        -> mode selector a1 (data[0] & 3, values 0..3)
 *   byte[1 .. N-1] -> NUL-terminated interface name a2 (bounded copy, 255 max)
 *   The full testcase is additionally registered with set_input() so any
 *   reconstructed stdin consumer reads from the same buffer.
 */

#include <stddef.h>
#include <stdint.h>

/* Entry is defined in reconstruction.c (core source). */
void *sub_4260D0(int a1, const char *a2);

/* ------------------------------------------------------------------------- */
/* stdin_input capability (agent5_generated: set_input / push_stdin).         */
/* ------------------------------------------------------------------------- */
#define FIRMFUZZ_STDIN_CAP 8192

static unsigned char firmfuzz_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t         firmfuzz_stdin_len;
static size_t         firmfuzz_stdin_cursor;

void set_input(const unsigned char *data, size_t size);
void push_stdin(const unsigned char *data, size_t size);

static void firmfuzz_copy_bytes(unsigned char *dst,
                                const unsigned char *src,
                                size_t n)
{
  size_t i;

  for (i = 0; i < n; ++i)
    dst[i] = src[i];
}

void set_input(const unsigned char *data, size_t size)
{
  if (size > FIRMFUZZ_STDIN_CAP)
    size = FIRMFUZZ_STDIN_CAP;
  if (size && data)
    firmfuzz_copy_bytes(firmfuzz_stdin_buf, data, size);
  firmfuzz_stdin_len = size;
  firmfuzz_stdin_cursor = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  size_t space = FIRMFUZZ_STDIN_CAP - firmfuzz_stdin_len;

  if (size > space)
    size = space;
  if (size && data)
    firmfuzz_copy_bytes(firmfuzz_stdin_buf + firmfuzz_stdin_len, data, size);
  firmfuzz_stdin_len += size;
}

/* ------------------------------------------------------------------------- */
/* Fuzz entry point.                                                          */
/* ------------------------------------------------------------------------- */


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
  int    mode;
  char   ifname[256];
  size_t name_len;
  size_t copy;

  if (size < 1)
    return 0;

  set_input(data, size);

  /* a1: mode selector. 1 = TX, 2 = RX, 0/3 = early-return path. */
  mode = (int)(data[0] & 3u);

  /* a2: interface name (bounded, NUL-terminated). */
  name_len = size - 1;
  copy = name_len;
  if (copy > sizeof(ifname) - 1)
    copy = sizeof(ifname) - 1;
  if (copy)
    firmfuzz_copy_bytes((unsigned char *)ifname, data + 1, copy);
  ifname[copy] = '\0';

  (void)sub_4260D0(mode, ifname);

  return 0;
}
