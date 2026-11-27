/*
 * libFuzzer driver for reconstructed entry sub_408170
 * contract_2dee87c2c84b
 *
 * Entry signature (per runtime_api_contract + reconstructed source):
 *   int sub_408170(char *a1);
 *
 * a1 is the path to a SEAMA firmware image opened with fopen(path, "r+").
 * The attacker-controlled sink argument is the "dev=" value embedded in the
 * image meta, which reaches fopen(dev_value, "w+") (path traversal /
 * arbitrary file access).
 *
 * Harness framing: the entire testcase buffer is the SEAMA image bytes.
 * The driver writes them to a worker-scoped file and passes that path to
 * sub_408170, so the "dev=" sink path is fuzz-controlled through the image
 * content. The runner rewrites the reconstructed source's fopen/printf
 * callsites to its shared sink hook runtime; this driver does not define
 * or emit any sink hook.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Reconstructed entry definition (defined in the core source). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_2dee87c2c84b/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_408170(char *a1);

/* ------------------------------------------------------------------ */
/* agent5_generated stdin shims: set_input / push_stdin                */
/* ------------------------------------------------------------------ */

#define FIRMFUZZ_STDIN_CAP 65536u

static unsigned char firmfuzz_stdin_buf[FIRMFUZZ_STDIN_CAP];
static size_t firmfuzz_stdin_len = 0;
static size_t firmfuzz_stdin_cur = 0;

void set_input(const unsigned char *data, size_t size)
{
  if (size > FIRMFUZZ_STDIN_CAP)
    size = FIRMFUZZ_STDIN_CAP;
  if (data && size)
    memcpy(firmfuzz_stdin_buf, data, size);
  firmfuzz_stdin_len = size;
  firmfuzz_stdin_cur = 0;
}

void push_stdin(const unsigned char *data, size_t size)
{
  size_t room = FIRMFUZZ_STDIN_CAP - firmfuzz_stdin_len;

  if (size > room)
    size = room;
  if (data && size)
    memcpy(firmfuzz_stdin_buf + firmfuzz_stdin_len, data, size);
  firmfuzz_stdin_len += size;
}

/* ------------------------------------------------------------------ */
/* Worker-scoped runtime file for the SEAMA image                      */
/* ------------------------------------------------------------------ */

#define FIRMFUZZ_DEFAULT_RW_BASE                                        \
  "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/" \
  "contracts/contract_2dee87c2c84b/fs_workers"

static const char *worker_rw_root(void)
{
  static char dir[1024];
  const char *base;
  const char *wid;
  char idbuf[32];

  if (dir[0])
    return dir;

  base = getenv("FIRMFUZZ_FS_RW_BASE");
  if (!base || !*base)
    base = FIRMFUZZ_DEFAULT_RW_BASE;

  wid = getenv("FIRMFUZZ_WORKER_ID");
  if (!wid || !*wid) {
    snprintf(idbuf, sizeof(idbuf), "%ld", (long)getpid());
    wid = idbuf;
  }

  snprintf(dir, sizeof(dir), "%s/%s", base, wid);

  (void)mkdir(base, 0755);
  if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
    /* Best-effort fallback so the fuzzer still runs. */
    snprintf(dir, sizeof(dir), "/tmp/firmfuzz_%s", wid);
    (void)mkdir(dir, 0755);
  }
  return dir;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  FILE *fp;
  char img_path[1150];
  const char *root;

  if (!Data || Size == 0)
    return 0;

  /* Store the current testcase for the stdin shim (no-op for this entry,
   * which reads from a file, but keeps the byte stream shim coherent). */
  set_input(Data, Size);

  root = worker_rw_root();
  if (!root || !*root)
    return 0;

  snprintf(img_path, sizeof(img_path), "%s/fuzz_seama.img", root);

  fp = fopen(img_path, "wb");
  if (!fp)
    return 0;
  (void)fwrite(Data, 1, Size, fp);
  fclose(fp);

  (void)sub_408170(img_path);

  (void)unlink(img_path);
  return 0;
}
