/*
 * libFuzzer driver for entry function sub_40CA68.
 *
 * Entry: sub_40CA68(char *a1, char *a2)   (defined in reconstruction.c)
 *   a1 -> caller-built 67-byte request struct (v42):
 *         offset 0..3   : v42[0]
 *         offset 4..7   : v42[1] = selector (account name to match)   [MIPS:4B]
 *         offset 8..11  : v42[2] = hmac input                         [MIPS:4B]
 *         offset 12..66 : strcpy destination (sink)                   [55 bytes]
 *   a2 -> output buffer receiving the decoded (comma/backslash unescaped)
 *         value field of the matched account line.
 *
 * sub_40CA68 opens /var/run/storage_account_root, scans "account:value" lines,
 * and for the line whose account name matches the selector, decodes the value
 * into a2 and strcpy's the matched account name into a1+12. The length of the
 * copied account name is taken directly from the store file, so the fuzz
 * input is delivered as the store-file content (a runtime file override): the
 * account-name length controls strncpy(src,...,n), src[n]=0 and the strcpy
 * sink, giving input-controlled length at a memory-copy sink.
 *
 * The selector is auto-derived from the first line's account name so that the
 * comparison gate (strncasecmp + s[v9]==':') is satisfiable and the sink is
 * reachable for well-formed inputs; the fuzzer still controls every length.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Entry prototype (body lives in reconstruction.c). */
int sub_40CA68(char *a1, char *a2);

/* Fallback worker RW root, matching firmware_state_model filesystem_sandbox_policy. */
#define FIRMFUZZ_DEFAULT_FS_RW_BASE \
    "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_aa45afb5b92f/fs_workers"

/*
 * Resolve <rw_base>/<worker-id><firmware_path> for a /var/run path. The
 * runner's filesystem sandbox remaps the target's fopen("/var/run/...") to
 * this same worker-specific RW location, so fixture writes must land here.
 */
static void firmfuzz_worker_rw_path(char *out, size_t outsz, const char *fw_path)
{
    const char *base = getenv("FIRMFUZZ_FS_RW_BASE");
    if (base == NULL || base[0] == '\0')
        base = FIRMFUZZ_DEFAULT_FS_RW_BASE;

    const char *wid = getenv("FIRMFUZZ_WORKER_ID");
    char widbuf[64];
    if (wid == NULL || wid[0] == '\0') {
        snprintf(widbuf, sizeof(widbuf), "%ld", (long)getpid());
        wid = widbuf;
    }

    snprintf(out, outsz, "%s/%s%s", base, wid, fw_path);
}

/* Best-effort recursive mkdir. */
static void firmfuzz_mkdir_p(const char *path)
{
    char tmp[1024];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp))
        return;
    memcpy(tmp, path, n + 1);
    for (char *p = tmp + 1; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

/*
 * Write the testcase bytes as the mutable runtime account store. This is the
 * per-testcase reset for the /var/run scratch state: fopen("w") truncates any
 * previous content and the file is fully rewritten from the current input.
 */
static void firmfuzz_seed_storage_account_root(const uint8_t *data, size_t size)
{
    char dir[1024];
    char path[1024];

    firmfuzz_worker_rw_path(dir, sizeof(dir), "/var/run");
    firmfuzz_mkdir_p(dir);

    firmfuzz_worker_rw_path(path, sizeof(path), "/var/run/storage_account_root");

    FILE *fp = fopen(path, "w");
    if (fp == NULL)
        return;
    if (size > 0)
        (void)fwrite(data, 1, size, fp);
    (void)fclose(fp);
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
    /* Always (re)write the mutable fixture; also truncates on empty input. */
    firmfuzz_seed_storage_account_root(Data, Size);

    if (Size == 0)
        return 0;

    /* Caller-built structured argument v42: exactly 67 bytes. */
    char v42[67];
    memset(v42, 0, sizeof(v42));

    /*
     * First line ends at the first '\n' (getline semantics). The account name
     * is the prefix up to the first ':' before that newline, mirroring the
     * target's strchr(s, ':') which also stops at an embedded NUL.
     */
    size_t line_end = 0;
    while (line_end < Size && Data[line_end] != '\n')
        ++line_end;

    size_t colon = 0;
    while (colon < line_end && Data[colon] != ':' && Data[colon] != '\0')
        ++colon;

    char *selector = (char *)malloc(colon + 1);
    if (selector == NULL)
        return 0;
    if (colon > 0)
        memcpy(selector, Data, colon);
    selector[colon] = '\0';

    /* v42[1] = dest (selector pointer); the reconstruction reads it as
     * *(const char **)(a1 + 4). */
    *(const char **)(v42 + 4) = selector;

    /* Output buffer for the decoded value field. */
    char a2buf[4096];
    memset(a2buf, 0, sizeof(a2buf));

    (void)sub_40CA68(v42, a2buf);

    free(selector);
    return 0;
}
