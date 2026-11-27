/*
 * libFuzzer harness for sub_40CEC0 (dir-860l_revb firmware update /
 * SEAMA container parser).
 *
 * Entry: sub_40CEC0(const char *a1) opens the file named by a1 with
 *        fopen(a1, "r+") and parses a 12-byte SEAMA header plus its
 *        metadata blob. Attacker-controlled "dev=<value>" metadata entries
 *        (no data payload) are forwarded into sobj_add_string(), where the
 *        reconstructed strcpy() sink is reached.
 *
 * Delivery: the testcase bytes are the raw SEAMA stream. The harness stages
 *           them into a worker-private temporary file and passes that path
 *           as the entry argument (matching the firmware's argv_path /
 *           file_or_stdin input channel).
 *
 * The entry prototype below matches the reconstructed definition; the
 * definition itself lives in reconstruction.c.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

/* Entry function prototype (defined in reconstruction.c). */
int sub_40CEC0(const char *a1);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char tmpl[] = "/tmp/firmfuzz_seama_XXXXXX";
    int fd;
    size_t off;
    ssize_t n;

    /* Stage the raw SEAMA testcase bytes into a private temporary file. */
    fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;

    off = 0;
    while (off < size) {
        n = write(fd, data + off, size - off);
        if (n <= 0)
            break;
        off += (size_t)n;
    }
    if (close(fd) != 0)
        return 0;

    /* Run the entry against the fuzzed SEAMA stream. */
    sub_40CEC0(tmpl);

    /* Clean up the staged file. */
    unlink(tmpl);

    return 0;
}
