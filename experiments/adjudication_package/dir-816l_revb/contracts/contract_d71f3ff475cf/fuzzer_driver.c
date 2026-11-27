/*
 * LibFuzzer driver for entry function weblogin_log (0x405c70).
 *
 * Entry binding (runtime_api_contract): argc_argv
 *   int weblogin_log(int a1, char *a2);
 *   invocation: weblogin_log(argc, argv);
 *
 * Seed ABI (explicit framing):
 *   bytes[0..3]  -> a1 (argc), little-endian int status/result code
 *   bytes[4..N]  -> a2 (argv), NUL-terminated remote-address string
 *
 * The string argument is copied into a fresh writable heap buffer because
 * weblogin_log writes back through a2 (a2[0..3] = 0 and strcpy(a2, ...)).
 * The sink is strcpy(s, a2) into a 40-byte stack buffer; the runner's sink
 * hook runtime observes strcpy and ASAN reports the overflow.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Entry function defined in the reconstructed core source. */
int weblogin_log(int a1, char *a2);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
        return 0;

    int argc;
    memcpy(&argc, data, sizeof(argc));

    const size_t slen = size - 4;
    char *argv = (char *)malloc(slen + 1);
    if (argv == NULL)
        return 0;

    memcpy(argv, data + 4, slen);
    argv[slen] = '\0';

    weblogin_log(argc, argv);

    free(argv);
    return 0;
}
