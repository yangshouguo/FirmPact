/*
 * Agent7 libFuzzer driver for decompiled entry: weblogin_log (0x405cf0)
 *
 * Reconstructed entry signature (per runtime_api_contract entry_binding):
 *     int weblogin_log(int a1, int a2);
 *
 *   a1 : authentication-result scalar (0x40aaec caller passes the return of
 *        authentication()). It selects the vsyslog branch in weblogin_log.
 *   a2 : remote-address string. In the 32-bit firmware ABI this register holds
 *        a pointer to the tainted string handed to strcpy(s, a2) and to the
 *        sub_405C00(...)->vsyslog variadic logging closure.
 *
 * The sink of interest is strcpy (memory_corruption): when a2 begins with the
 * 7-byte prefix "::ffff:", weblogin_log copies a2 into a 40-byte stack buffer
 * with strcpy(s, a2), so an over-long ::ffff: address overflows the stack.
 *
 * Testcase byte layout (bytes, little-endian):
 *   [0 .. 3]    -> a1 (int)
 *   [4 .. end]  -> a2 string bytes (embedded NULs terminate early; the driver
 *                  guarantees a final NUL terminator)
 *
 * Note: getenv keys REQUEST_METHOD / REQUEST_URI from the caller's
 * entry_state_init are consumed by sessioncgi_main (link-only stub here) and
 * are not read by weblogin_log itself. No env shim API is callable in this
 * contract, so they are intentionally left untouched.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Explicit prototype matching the reconstructed definition. */
int weblogin_log(int a1, int a2);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < sizeof(int))
    return 0;

  /* a1: authentication result scalar, taken verbatim from the testcase. */
  int a1;
  memcpy(&a1, data, sizeof(a1));

  /* a2: NUL-terminated, writable string buffer controlled by the testcase. */
  const size_t strsz = size - sizeof(int);
  char *a2buf = (char *)malloc(strsz + 1);
  if (!a2buf)
    return 0;

  memcpy(a2buf, data + sizeof(int), strsz);
  a2buf[strsz] = '\0';

  /*
   * a2 is passed through the firmware's int-width register ABI. uintptr_t is
   * used so the address is treated as an integer register value, matching the
   * reconstructed prototype (the callee casts it back with (const char *)a2).
   */
  weblogin_log(a1, (int)(uintptr_t)a2buf);

  free(a2buf);
  return 0;
}
