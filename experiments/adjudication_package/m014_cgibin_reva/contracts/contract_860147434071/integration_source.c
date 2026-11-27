/*
 * Source-to-sink reconstruction
 * -----------------------------
 * contract : contract_860147434071
 * entry    : sub_4148A0  (0x4148a0)
 * sink     : popen       (0x43c17c)
 *
 * Path:
 *   sub_4148A0(a1, a2, a3)  --a1 unchanged--> popen(a1, "r")
 *   popen() runs a shell command; sub_4148A0 drains the shell's stdout into a2
 *   (a hand-rolled, buffer-accelerated fgets) and trims a trailing newline.
 *
 * sub_4148A0 is reconstructed verbatim from the inlined IDA decompile
 * (0x4148A0.c) and cross-checked against 0x4148A0.asm. a1 is propagated into
 * popen unmodified -- no constant is substituted -- which is what keeps the
 * command-injection trigger reachable. Required label LABEL_9, branch order,
 * the fast-path skip of the EOF test, cleanup (pclose) and sink-argument
 * construction are preserved exactly.
 *
 * popen/pclose (0x43c17c / 0x43c158) and __fgetc_unlocked / _fgetc_unlocked
 * (0x43c0e0 / 0x43c158 helpers) are imported libc symbols; IDA's export for
 * 0x43c17c is `.extern popen` with decompile returning None. They are given
 * real bodies here (pipe + fork + /bin/sh -c <command>) rather than left as
 * bare extern declarations so the sink stays reachable.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>

/* ------------------------------------------------------------------------- */
/* popen / pclose / _fgetc_unlocked : real shell-execution endpoint + support */
/* ------------------------------------------------------------------------- */

#define POPEN_MAX 64

/* Associates the stream returned by popen() with the shell child's pid so
 * pclose() can reap it (mirrors libc's internal popen bookkeeping). */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_860147434071/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
static struct {
    FILE *fp;
    pid_t pid;
} popen_slots[POPEN_MAX];

/* Unlocked character read used on the buffered slow path of the reader below.
 * Corresponds to the imported unlocked-char helper reached from sub_4148A0. */
static int _fgetc_unlocked(FILE *stream)
{
    return getc_unlocked(stream);
}

FILE *sink_hook_popen(const char *command, const char *type)
{
    int fds[2];
    pid_t pid;
    FILE *fp;
    int slot;

    if (command == NULL || type == NULL)
        return NULL;
    if (type[0] != 'r' && type[0] != 'w')
        return NULL;

    if (pipe(fds) < 0)
        return NULL;

    pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return NULL;
    }

    if (pid == 0) {
        /* Child: attach the pipe end to the shell's std stream, then exec. */
        if (type[0] == 'r') {
            close(fds[0]);
            if (fds[1] != STDOUT_FILENO) {
                dup2(fds[1], STDOUT_FILENO);
                close(fds[1]);
            }
        } else {
            close(fds[1]);
            if (fds[0] != STDIN_FILENO) {
                dup2(fds[0], STDIN_FILENO);
                close(fds[0]);
            }
        }
        sink_hook_execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        _exit(127);
    }

    /* Parent: keep the usable end and wrap it in a stdio stream. */
    if (type[0] == 'r') {
        close(fds[1]);
        fp = fdopen(fds[0], type);
    } else {
        close(fds[0]);
        fp = fdopen(fds[1], type);
    }
    if (fp == NULL)
        return NULL;

    for (slot = 0; slot < POPEN_MAX; ++slot) {
        if (popen_slots[slot].fp == NULL) {
            popen_slots[slot].fp = fp;
            popen_slots[slot].pid = pid;
            return fp;
        }
    }

    fclose(fp);
    return NULL;
}

int pclose(FILE *stream)
{
    pid_t pid = (pid_t)-1;
    int status = -1;
    int slot;

    for (slot = 0; slot < POPEN_MAX; ++slot) {
        if (popen_slots[slot].fp == stream) {
            pid = popen_slots[slot].pid;
            popen_slots[slot].fp = NULL;
            break;
        }
    }
    fclose(stream);

    if (pid != (pid_t)-1) {
        while (waitpid(pid, &status, 0) == (pid_t)-1 && errno == EINTR)
            ;
    }
    return status;
}

/* ------------------------------------------------------------------------- */
/* sub_4148A0 : entry function (reconstructed from 0x4148A0.c / 0x4148A0.asm)*/
/* ------------------------------------------------------------------------- */

int sub_4148A0(const char *a1, char *a2, int a3)
{
    FILE *v4;              /* $s1 */
    unsigned int i;        /* $s2 */
    char *IO_write_base;   /* $v0 */
    char *v8;              /* $v1 */
    char *v9;              /* $s0 */
    int result;            /* $v0 */
    int c;                 /* byte carried out of the buffered / fgetc paths */

    v4 = sink_hook_popen(a1, "r");
    if (!v4) {
        *a2 = 0;
        return -1;
    }
    for (i = 0; i < (unsigned int)(a3 - 1); ++i) {
        if (v4->_chain) {
            IO_write_base = v4->_IO_write_base;
            if (IO_write_base < v4->_IO_write_end) {
                c = (unsigned char)*IO_write_base;
                v4->_IO_write_base = IO_write_base + 1;
                goto LABEL_9;
            }
            c = _fgetc_unlocked(v4);
        } else {
            c = fgetc(v4);
        }
        if (c == -1)
            break;
LABEL_9:
        v8 = (char *)&a2[i];
        *v8 = (char)c;
    }
    a2[i] = 0;
    pclose(v4);
    v9 = &a2[strlen(a2) - 1];
    result = 0;
    if (*v9 == 10)
        *v9 = 0;
    return result;
}
