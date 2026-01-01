/*
 * LibFuzzer harness for the reconstructed firmware entry `auth_check_time`
 * (contract_5f36ee7fb8a9).
 *
 * Entry binding (runtime_api_contract.json):
 *   style      : single_integer
 *   prototype  : void __fastcall auth_check_time(int a1);
 *   invocation : auth_check_time(0);
 *
 * The only external input consumed by this slice is the NVRAM key
 * "http_timeout_value", read through nvram_safe_get() and converted with
 * atoi().  Fuzz bytes are routed to that value as a bounded, NUL-terminated
 * string, so the branch `auth_count == 12 * atoi(value)` is
 * attacker-controllable.
 *
 * The reconstructed core source is included directly (single translation
 * unit) so the mutable firmware globals (auth_count, dword_10000110,
 * loginList, dword_10007330) can be reset deterministically before each
 * testcase.
 *
 * The `free` sink inside update_logout_list() is rewritten to the runner's
 * sink-hook runtime by the deterministic post-pass before this file is
 * built.  This driver neither calls nor implements any runner-managed or
 * agent5-forbidden runtime API.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* --- pull in the reconstructed firmware source (single translation unit) --- */
#if defined(__has_include)
#  if __has_include("auth_check_time.c")
#    include "auth_check_time.c"
#  elif __has_include("../../phase_03/core_sources/auth_check_time.c")
#    include "../../phase_03/core_sources/auth_check_time.c"
#  else
#    error "auth_check_time.c core source not found; add its directory to -I"
#  endif
#else
#  include "auth_check_time.c"
#endif

/* Bounded storage for the fuzz-controlled NVRAM value. */
static char g_http_timeout_value[32];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t copy;

    /* Deterministic per-testcase reset of mutable firmware state. */
    auth_count = 0;
    dword_10000110 = 0;
    memset(loginList, 0, sizeof(loginList));
    memset(&dword_10007330, 0, sizeof(dword_10007330));

    /* Frame the testcase bytes as the decimal string returned by
       nvram_safe_get("http_timeout_value").  Bound the copy and always
       NUL-terminate so atoi() never reads out of bounds. */
    copy = size < (sizeof(g_http_timeout_value) - 1u)
               ? size
               : (sizeof(g_http_timeout_value) - 1u);
    if (copy != 0u)
        memcpy(g_http_timeout_value, data, copy);
    g_http_timeout_value[copy] = '\0';

    /* Register the fuzz-controlled value in the backfilled NVRAM store.  The
       lookup loop matches "http_timeout_value" at index 0 and returns
       immediately, so it never reads past the single-element table. */
    nvram_store[0].name = "http_timeout_value";
    nvram_store[0].value = g_http_timeout_value;

    /* Entry invocation exactly as specified by the runtime API contract. */
    auth_check_time(0);

    return 0;
}
