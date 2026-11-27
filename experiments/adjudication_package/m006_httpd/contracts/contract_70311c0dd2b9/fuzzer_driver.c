/*
 * libFuzzer driver for entry function upload_configuration_init (0x42ebb0)
 * Contract: contract_70311c0dd2b9
 *
 * The entry opens the uploaded configuration file (firmware path
 * /var/tmp/nvram.tmp, remapped to the worker RW root by the runner's
 * filesystem sandbox) and, for every line that does not contain `needle`,
 * appends the raw line onto the caller-supplied accumulator `s` via
 * sprintf(s, "%s%s", s, sa). The unbound file contents are the source and
 * sprintf is the sink (memory_corruption / format_string).
 *
 * Testcase framing (explicit and simple):
 *   - The entire testcase byte stream is written verbatim into the worker
 *     runtime override of /var/tmp/nvram.tmp (the "file_or_stdin" content).
 *   - The terminator `needle` is a fixed sentinel unlikely to occur in fuzz
 *     data, so the append loop drives maximal sink coverage.
 *   - The caller accumulator `s` models the firmware's fixed-size buffer; the
 *     unbounded sprintf accumulation overflows it and is caught by ASan.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_70311c0dd2b9/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
#ifndef __fastcall
#define __fastcall
#endif

/* Reconstructed entry (defined in upload_configuration_init.c). */
char *__fastcall upload_configuration_init(char *filename, char *s, char *needle);

#define FIRMFUZZ_DEFAULT_RW_ROOT \
  "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_70311c0dd2b9/fs_workers"
#define FIRMFUZZ_TARGET_DIR "/var/tmp"
#define FIRMFUZZ_TARGET_FILE "nvram.tmp"
#define FIRMFUZZ_NEEDLE "FIRMFUZZ_CONFIG_TERMINATOR_9c4e7b2a"
#define FIRMFUZZ_ACCUM_SIZE (256u)

static const char *firmfuzz_rw_base(void) {
  const char *e = getenv("FIRMFUZZ_FS_RW_BASE");
  return (e && e[0]) ? e : FIRMFUZZ_DEFAULT_RW_ROOT;
}

static void firmfuzz_worker_id(char *out, size_t cap) {
  const char *e = getenv("FIRMFUZZ_WORKER_ID");
  if (e && e[0]) {
    snprintf(out, cap, "%s", e);
  } else {
    snprintf(out, cap, "%ld", (long)getpid());
  }
}

/* Create every missing leading directory component (idempotent). */
static int firmfuzz_mkdir_p(const char *path) {
  char tmp[1024];
  size_t len;
  char *p;

  if (path == NULL || path[0] == '\0') {
    return -1;
  }
  len = strlen(path);
  if (len >= sizeof(tmp)) {
    return -1;
  }
  memcpy(tmp, path, len + 1);
  if (tmp[len - 1] == '/') {
    tmp[len - 1] = '\0';
  }
  for (p = tmp + 1; *p; ++p) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
      }
      *p = '/';
    }
  }
  if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
    return -1;
  }
  return 0;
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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    firmfuzz_fs_init_sandbox();
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  char worker[64];
  char dir[1024];
  char path[1100];
  char needle[sizeof(FIRMFUZZ_NEEDLE)];
  char *accum;
  int fd;
  size_t off;
  ssize_t written;

  firmfuzz_worker_id(worker, sizeof(worker));

  snprintf(dir, sizeof(dir), "%s/%s%s", firmfuzz_rw_base(), worker,
           FIRMFUZZ_TARGET_DIR);
  if (firmfuzz_mkdir_p(dir) != 0) {
    return 0;
  }

  snprintf(path, sizeof(path), "%s/%s", dir, FIRMFUZZ_TARGET_FILE);

  /* Runtime override: testcase bytes become the uploaded configuration file. */
  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    return 0;
  }
  off = 0;
  while (off < Size) {
    written = write(fd, Data + off, Size - off);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      close(fd);
      return 0;
    }
    if (written == 0) {
      break;
    }
    off += (size_t)written;
  }
  close(fd);

  /* Caller-supplied accumulator; empty string models the pre-initialised
   * destination the reconstructed caller passes in. */
  accum = (char *)malloc(FIRMFUZZ_ACCUM_SIZE);
  if (accum == NULL) {
    return 0;
  }
  accum[0] = '\0';

  memcpy(needle, FIRMFUZZ_NEEDLE, sizeof(needle));

  (void)upload_configuration_init(FIRMFUZZ_TARGET_DIR "/" FIRMFUZZ_TARGET_FILE,
                                  accum, needle);

  free(accum);
  return 0;
}
