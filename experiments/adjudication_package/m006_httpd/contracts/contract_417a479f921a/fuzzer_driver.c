/*
 * FirmFuzz state-aware libFuzzer driver for display_wlan_frames
 * contract_417a479f921a
 *
 * Entry: void *display_wlan_frames(int a1)      (0x427bb8)
 * Sink:  memcpy(&p_frames, v2, v8 - v2 - 10)    (0x427dc0 -> 0x1006f1a8)
 *        unbounded length copied into the 36-byte .bss buffer p_frames.
 *
 * Testcase-byte framing (explicit and simple):
 *   Data[0]         -> entry argument a1, mapped to {0,1,2,3} via low two bits
 *                      (a1 == 2 takes the TX-frame extraction branch)
 *   Data[1..Size-1] -> bytes written into the runtime override of the firmware
 *                      file /var/misc/frame.txt, which the entry fread()s and
 *                      then searches with strstr("frame:")/strstr("TX").
 *                      A single NUL byte is appended so the reconstructed
 *                      strstr() calls stay in-bounds and the crash surfaces
 *                      at the memcpy sink instead of an unrelated OOB scan.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Entry prototype reconstructed from the decompiled definition. */
void *display_wlan_frames(int a1);

/* Default writable sandbox root from firmware_state_model
 * (fs_workers/<worker-id>/...).  Shared RO fixtures live in fs_ro/ and are
 * never rewritten by this harness. */
#define FIRMFUZZ_DEFAULT_RW_ROOT \
  "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_417a479f921a/fs_workers"

/* -------------------------------------------------------------------------
 * Agent5-generated stdin shim (contract capability: stdin_input).
 * display_wlan_frames reads a file, not stdin, so these are wired but the
 * file override below is the effective delivery channel.
 * ------------------------------------------------------------------------- */
static const unsigned char *firmfuzz_stdin_buf = NULL;
static size_t firmfuzz_stdin_len = 0;
static size_t firmfuzz_stdin_pos = 0;

void set_input(const unsigned char *data, size_t size)
{
  firmfuzz_stdin_buf = data;
  firmfuzz_stdin_len = size;
  firmfuzz_stdin_pos = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  firmfuzz_stdin_buf = data;
  firmfuzz_stdin_len = size;
  firmfuzz_stdin_pos = 0;
}

/* -------------------------------------------------------------------------
 * Filesystem runtime-override helpers.
 * Resolve the worker-specific writable root, then create parent directories
 * and write the fuzz bytes.  Resolution order:
 *   FIRMFUZZ_FS_RW_BASE  (worker-specific root, already includes worker id)
 *   else default_rw_root / FIRMFUZZ_WORKER_ID (or getpid()).
 * ------------------------------------------------------------------------- */
static void firmfuzz_mkdir_parents(const char *path)
{
  char tmp[1024];
  int r;
  char *p;

  r = snprintf(tmp, sizeof(tmp), "%s", path);
  if (r < 0 || (size_t)r >= sizeof(tmp))
    return;

  for (p = tmp + 1; *p; ++p) {
    if (*p == '/') {
      *p = '\0';
      (void)mkdir(tmp, 0755);
      *p = '/';
    }
  }
}

static void firmfuzz_worker_path(char *out, size_t outsz, const char *rel)
{
  const char *rw = getenv("FIRMFUZZ_FS_RW_BASE");

  if (rw && *rw) {
    (void)snprintf(out, outsz, "%s/%s", rw, rel);
    return;
  }

  {
    const char *wid = getenv("FIRMFUZZ_WORKER_ID");
    char pidbuf[32];

    if (!wid || !*wid) {
      (void)snprintf(pidbuf, sizeof(pidbuf), "%ld", (long)getpid());
      wid = pidbuf;
    }
    (void)snprintf(out, outsz, "%s/%s/%s", FIRMFUZZ_DEFAULT_RW_ROOT, wid, rel);
  }
}

static void firmfuzz_write_override(const char *rel,
                                    const unsigned char *data,
                                    size_t size)
{
  char path[1152];
  FILE *f;

  firmfuzz_worker_path(path, sizeof(path), rel);
  firmfuzz_mkdir_parents(path);

  f = fopen(path, "wb");
  if (!f)
    return;

  if (size)
    (void)fwrite(data, 1, size, f);

  /* NUL-terminate the reconstructed strstr() source buffer. */
  (void)fputc('\0', f);
  (void)fclose(f);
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
  int a1;
  const unsigned char *content;
  size_t content_len;

  if (Size < 1)
    return 0;

  /* Wire the stdin channel (no-op for this file-reading entry). */
  set_input(Data, Size);

  a1 = (int)(Data[0] & 0x3u); /* {0,1,2,3}; a1 == 2 reaches the sink branch */
  content = Data + 1;
  content_len = Size - 1;

  firmfuzz_write_override("var/misc/frame.txt", content, content_len);

  (void)display_wlan_frames(a1);

  /* Do not retain fuzz-input pointers past the testcase. */
  firmfuzz_stdin_buf = NULL;
  firmfuzz_stdin_len = 0;
  firmfuzz_stdin_pos = 0;

  return 0;
}
