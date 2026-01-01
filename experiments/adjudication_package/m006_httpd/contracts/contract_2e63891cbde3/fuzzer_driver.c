/*
 * get_if_macaddr fuzzer driver (FirmFuzz Agent7 / stage 7)
 *
 * Entry:  int get_if_macaddr(int a1, char *a2)
 * Binding style: argc_argv  ->  get_if_macaddr(argc, argv)
 *
 * The harness builds argc/argv from bounded testcase bytes, installs the
 * testcase as the stdin byte stream via the contract-provided set_input shim,
 * and invokes the reconstructed entry.  Runtime sinks (system/fopen/printf)
 * are rewritten by the runner to the shared sink-hook runtime; this driver
 * never executes them directly.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Reconstructed entry prototype (matches phase_03 core source). */
extern int get_if_macaddr(int a1, char *a2);

#define FIRMFUZZ_MAX_ARGC 8
#define FIRMFUZZ_ARGV_STR_CAP 63
#define FIRMFUZZ_STDIN_CAP 4096

/*
 * argv storage: 9 pointers (72 bytes on LP64, 36 on ILP32).  The entry treats
 * a2 as the caller-supplied output buffer and writes an 18-byte MAC string,
 * so the pointer array is deliberately fixed-size and always large enough to
 * avoid a harness-artifact overflow.
 */
static char firmfuzz_argv_storage[FIRMFUZZ_MAX_ARGC][FIRMFUZZ_ARGV_STR_CAP + 1];
static char *firmfuzz_argv[FIRMFUZZ_MAX_ARGC + 1];

/* ---- agent5_generated stdin shims (stdin_input capability) ---- */
static unsigned char firmfuzz_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t firmfuzz_stdin_len = 0;
static size_t firmfuzz_stdin_pos = 0;

/* Store the current testcase buffer and reset the read cursor. */
void set_input(const unsigned char *data, size_t size)
{
  if (size > FIRMFUZZ_STDIN_CAP)
    size = FIRMFUZZ_STDIN_CAP;
  if (size != 0 && data != NULL)
    memcpy(firmfuzz_stdin_buf, data, size);
  firmfuzz_stdin_len = size;
  firmfuzz_stdin_pos = 0;
}

/* Append stdin bytes for reconstructed stdin consumers (bounded copy only). */
void push_stdin(const unsigned char *data, size_t size)
{
  size_t room;

  if (data == NULL || size == 0)
    return;
  room = FIRMFUZZ_STDIN_CAP - firmfuzz_stdin_len;
  if (size > room)
    size = room;
  memcpy(firmfuzz_stdin_buf + firmfuzz_stdin_len, data, size);
  firmfuzz_stdin_len += size;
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
  int argc = 0;
  size_t off = 0;
  int i = 0;

  /* Byte 0 selects the interface index (argc), clamped to [0, 8]. */
  if (Size > 0) {
    argc = (int)(Data[0] % (FIRMFUZZ_MAX_ARGC + 1));
    off = 1;
  }

  /* Build argv from the remaining NUL-separated, bounded testcase bytes. */
  while (i < argc && off < Size) {
    size_t avail = Size - off;
    const uint8_t *nul = (const uint8_t *)memchr(Data + off, 0, avail);
    size_t toklen = (nul != NULL) ? (size_t)(nul - (Data + off)) : avail;

    if (toklen > FIRMFUZZ_ARGV_STR_CAP)
      toklen = FIRMFUZZ_ARGV_STR_CAP;
    memcpy(firmfuzz_argv_storage[i], Data + off, toklen);
    firmfuzz_argv_storage[i][toklen] = '\0';
    firmfuzz_argv[i] = firmfuzz_argv_storage[i];

    off += toklen;
    if (nul != NULL)
      off += 1;      /* consume the NUL terminator */
    else
      off = Size;    /* consumed the remainder */
    ++i;
  }
  firmfuzz_argv[i] = NULL;

  /* Install the testcase as the stdin byte stream (bounded copy). */
  set_input(Data, Size);

  /* Invoke entry: a1 = interface index (argc), a2 = caller buffer (argv). */
  (void)get_if_macaddr(argc, (char *)firmfuzz_argv);

  return 0;
}
