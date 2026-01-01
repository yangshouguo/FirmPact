/*
 * sub_4316E8_fuzzer.c
 *
 * libFuzzer driver for reconstructed entry sub_4316E8.
 *
 * Reconstructed entry (core source sub_4316E8.c):
 *   int sub_4316E8(const char *a1, unsigned char *a2);
 *   - a1 : file path opened with fopen(a1, "r")  (path-traversal sink)
 *   - a2 : caller-supplied output buffer drained by the read loop.
 *
 * Entry binding (runtime_api_contract): style "argc_argv",
 * invocation "sub_4316E8(argc, argv);". The fuzzed path is carried by
 * argv[1] into a1, and a2 is a stack output buffer.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Reconstructed entry definition lives in the core source; declare it here. */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_954c2c32beb9/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_4316E8(const char *a1, unsigned char *a2);

/*
 * Agent5-generated stdin shims (runtime_api_contract agent5_generated_apis,
 * capability "stdin_input"). This entry does not itself read stdin, but the
 * firmware state model declares a stdin input channel, so the current
 * testcase is framed through the contract-allowed set_input API.
 */
static const unsigned char *g_stdin_data;
static size_t g_stdin_size;

void set_input(const unsigned char *data, size_t size)
{
    g_stdin_data = data;
    g_stdin_size = size;
}

void push_stdin(const unsigned char *data, size_t size)
{
    g_stdin_data = data;
    g_stdin_size = size;
}

#define MAX_ARGC 64
#define OUT_BUF_SIZE 4096

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
    const char *argv[MAX_ARGC + 1];
    char *owned[MAX_ARGC];
    unsigned char outbuf[OUT_BUF_SIZE];
    size_t argc = 0;
    size_t off = 0;
    size_t i;

    if (Data == NULL) {
        Data = (const uint8_t *)"";
        Size = 0;
    }

    set_input(Data, Size);

    /* argv[0]: fixed program name. */
    argv[argc] = "sub_4316E8";
    owned[argc] = NULL;
    argc++;

    /*
     * argv fuzzing: split the testcase bytes into NUL-terminated tokens.
     * argv[1] is the first token and is consumed by the entry as the file
     * path. Bounded scans only (memchr for NUL boundaries); no strlen/strchr
     * is ever applied to Data-derived pointers.
     */
    while (argc < MAX_ARGC && off < Size) {
        const void *nul = memchr(Data + off, '\0', Size - off);
        size_t len;
        char *copy;

        if (nul == NULL) {
            len = Size - off;
        } else {
            len = (size_t)((const char *)nul - (const char *)(Data + off));
        }

        copy = (char *)malloc(len + 1);
        if (copy == NULL) {
            break;
        }
        memcpy(copy, Data + off, len);
        copy[len] = '\0';

        owned[argc] = copy;
        argv[argc] = copy;
        argc++;

        if (nul == NULL) {
            off = Size;
        } else {
            off += len + 1;
        }
    }
    argv[argc] = NULL;

    /*
     * Reconstructed entry signature:
     *   sub_4316E8(const char *a1, unsigned char *a2)
     *   a1 -> argv[1] (fuzzed path, reaches fopen sink)
     *   a2 -> outbuf (caller output buffer)
     */
    {
        const char *path = (argc >= 2) ? argv[1] : "";
        (void)sub_4316E8(path, outbuf);
    }

    for (i = 1; i < argc; i++) {
        free(owned[i]);
    }

    g_stdin_data = NULL;
    g_stdin_size = 0;

    return 0;
}
