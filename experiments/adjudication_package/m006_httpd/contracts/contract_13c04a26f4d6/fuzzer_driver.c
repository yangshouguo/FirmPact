/*
 * libFuzzer driver for sub_451E9C (contract_13c04a26f4d6).
 *
 * Reconstructed entry:
 *   int sub_451E9C(const char *a1, _BYTE *a2);
 *     - fopen(a1, "rb"), MD5-hash the file contents, write the 16-byte
 *       digest into a2, memset() the on-stack MD5 context, fclose().
 *
 * Input framing (seed ABI):
 *   The entire testcase buffer is the file content. The harness writes the
 *   testcase bytes to a per-testcase temporary file and passes that file's
 *   path as a1. a2 is a fixed 16-byte digest buffer.
 *
 *   There is no env block and no argv layout; no getenv() consumers exist in
 *   this entry, so no environment bytes are parsed from the testcase.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>

typedef unsigned char _BYTE;

/* Explicit prototype matching the reconstructed definition. */
int sub_451E9C(const char *a1, _BYTE *a2);

/* ------------------------------------------------------------------ */
/* Agent5-generated stdin byte-stream shim (capability: stdin_input).  */
/* ------------------------------------------------------------------ */

/* Current testcase buffer, as stored by set_input(). Not used after the
 * testcase returns. */
static const unsigned char *g_cur_input = NULL;
static size_t g_cur_input_size = 0;

/* Bounded stdin append buffer for reconstructed stdin consumers. */
static unsigned char *g_stdin_buf = NULL;
static size_t g_stdin_buf_len = 0;
static size_t g_stdin_buf_cap = 0;

void set_input(const unsigned char *data, size_t size)
{
  g_cur_input = data;
  g_cur_input_size = size;
}

void push_stdin(const unsigned char *data, size_t size)
{
  size_t newcap;
  unsigned char *nb;

  if (size == 0)
    return;

  if (g_stdin_buf_len + size > g_stdin_buf_cap) {
    newcap = g_stdin_buf_cap ? g_stdin_buf_cap : 64;
    while (newcap < g_stdin_buf_len + size)
      newcap <<= 1;
    nb = (unsigned char *)malloc(newcap);
    if (!nb)
      return;
    if (g_stdin_buf_len)
      memcpy(nb, g_stdin_buf, g_stdin_buf_len);
    free(g_stdin_buf);
    g_stdin_buf = nb;
    g_stdin_buf_cap = newcap;
  }

  memcpy(g_stdin_buf + g_stdin_buf_len, data, size);
  g_stdin_buf_len += size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char path[64];
  unsigned char digest[16];
  int fd;
  size_t off;
  ssize_t nw;
  int ret;

  /* Seed the stdin shim with the current testcase. */
  set_input(data, size);

  /* Deliver the testcase bytes as the file content: write them to a
   * per-testcase temporary file and pass its path as a1. */
  memset(path, 0, sizeof(path));
  memcpy(path, "/tmp/firmfuzz_md5_XXXXXX", 24);
  fd = mkstemp(path);
  if (fd < 0)
    return 0;

  off = 0;
  while (off < size) {
    nw = write(fd, data + off, size - off);
    if (nw <= 0)
      break;
    off += (size_t)nw;
  }
  close(fd);

  (void)ret;
  ret = sub_451E9C(path, digest);

  /* Clean up the per-testcase file; the digest is intentionally unused. */
  unlink(path);

  return 0;
}
