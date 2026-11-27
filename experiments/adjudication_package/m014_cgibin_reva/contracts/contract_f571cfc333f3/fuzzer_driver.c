/*
 * libFuzzer harness for entry function sub_40FA44
 *   contract_f571cfc333f3  |  sink: sprintf  |  class: format_string / memory_corruption
 *
 * Reconstructed entry (reconstruct.c, compiled alongside this driver):
 *   int sub_40FA44(const char *a1, const char *a2);
 *     a1 -> service name string   (forwarded to sub_40F8A0 -> sprintf "%s")
 *     a2 -> namespace string      (forwarded to sub_40F8A0 -> sprintf "%s")
 *
 * sub_40F8A0 builds the SOAP response body into a fixed stack buffer and then
 * calls printf(s) on that buffer, so any attacker-controlled bytes embedded in
 * the response become the printf format string (format_string) and oversized
 * inputs overflow the 4100-byte stack buffer (memory_corruption).
 *
 * Seed ABI (entry_binding style: argc_argv):
 *   The testcase is a sequence of NUL-terminated strings. Up to MAX_ARGV
 *   strings are decoded with bounded scans; the first decoded string is passed
 *   as a1 and the second as a2. Missing arguments default to "".
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define MAX_ARGV 8
#define MAX_STR 8192

/* Reconstructed definition lives in reconstruct.c (linked with this driver). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_f571cfc333f3/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
extern int sub_40FA44(const char *a1, const char *a2);

static char g_argv_buf[MAX_ARGV][MAX_STR + 1];
static char *g_argv[MAX_ARGV];

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  if (Size == 0) {
    return 0;
  }

  int argc = 0;
  size_t off = 0;

  /* Decode NUL-separated strings from the bounded testcase bytes. */
  while (off < Size && argc < MAX_ARGV) {
    size_t start = off;
    size_t len = 0;
    while (off < Size && Data[off] != '\0') {
      off++;
      len++;
    }
    if (len > MAX_STR) {
      len = MAX_STR;
    }
    memcpy(g_argv_buf[argc], Data + start, len);
    g_argv_buf[argc][len] = '\0';
    g_argv[argc] = g_argv_buf[argc];
    argc++;
    if (off < Size) {
      off++; /* consume the NUL separator that terminated this string */
    }
  }

  const char *a1 = (argc >= 1) ? g_argv[0] : "";
  const char *a2 = (argc >= 2) ? g_argv[1] : "";

  sub_40FA44(a1, a2);

  return 0;
}
