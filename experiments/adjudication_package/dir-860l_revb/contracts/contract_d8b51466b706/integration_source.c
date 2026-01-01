/*
 * Reconstructed source-to-sink path.
 *
 *   contract : contract_d8b51466b706
 *   entry    : sub_424FC4 @ 0x424FC4
 *   sink     : popen     @ 0x44C530
 *
 * Source-to-sink path:
 *   sub_424FC4(a1 = command string, a2 = output buffer, a3 = buffer size)
 *       -> popen(a1, "r")                 ; command reaches the shell
 *       -> fgetc / _fgetc_unlocked        ; read child stdout into a2
 *       -> pclose                         ; reap child
 *   The command string a1 is the tainted source; it flows unmodified into
 *   popen(), which executes it through /bin/sh -c, i.e. the sink.
 *
 * The sink endpoint (popen @ 0x44C530) has no decompilable body in the
 * export (its disassembly is only ".extern popen", and the decompiler
 * returned None), so it is reconstructed here from the standard libc
 * popen/pclose contract. Its command argument is preserved verbatim and
 * handed to /bin/sh -c, keeping the sink reachable and faithful.
 *
 * Callees of the entry function that are plain libc helpers
 *   fgetc (0x44C3BC), _fgetc_unlocked (0x44C3F8), strlen (0x44C4AC)
 * are supplied by libc; pclose (0x44C514) is reconstructed together with
 * popen so the two are internally consistent.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-860l_revb/contracts/contract_d8b51466b706/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned char _BYTE;
typedef unsigned int  _DWORD;

/* Callee provided by libc (glibc internal fast path used by the entry
 * function's inlined fgetc). */
extern int _fgetc_unlocked(FILE *stream);

/* ------------------------------------------------------------------ */
/* Sink endpoint: popen @ 0x44C530                                     */
/*                                                                     */
/* Reconstructed standard libc semantics: build a pipe, fork, wire the */
/* requested direction, and exec /bin/sh -c <command>. The command      */
/* argument is passed through unchanged to the shell.                   */
/* ------------------------------------------------------------------ */

#define POPEN_TABLE_MAX 16

static struct {
    FILE  *fp;
    pid_t  pid;
} popen_table[POPEN_TABLE_MAX];
static unsigned int popen_table_n;

static int popen_remember(FILE *fp, pid_t pid)
{
    if (popen_table_n >= POPEN_TABLE_MAX)
        return -1;
    popen_table[popen_table_n].fp  = fp;
    popen_table[popen_table_n].pid = pid;
    popen_table_n++;
    return 0;
}

static pid_t popen_forget(FILE *fp)
{
    unsigned int i;

    for (i = 0; i < popen_table_n; i++) {
        if (popen_table[i].fp == fp) {
            pid_t pid = popen_table[i].pid;

            popen_table[i] = popen_table[popen_table_n - 1];
            popen_table_n--;
            return pid;
        }
    }
    return (pid_t)-1;
}

FILE *sink_hook_popen(const char *command, const char *type)
{
    int    pdes[2];
    int    read_mode;
    pid_t  pid;
    FILE  *fp;

    if (command == NULL || type == NULL) {
        errno = EINVAL;
        return NULL;
    }

    read_mode = (type[0] == 'r');

    if (pipe(pdes) < 0)
        return NULL;

    pid = fork();
    if (pid < 0) {
        int saved = errno;

        close(pdes[0]);
        close(pdes[1]);
        errno = saved;
        return NULL;
    }

    if (pid == 0) {
        /* Child: connect the requested end of the pipe to the shell. */
        if (read_mode) {
            close(pdes[0]);
            if (dup2(pdes[1], STDOUT_FILENO) != STDOUT_FILENO)
                _exit(127);
            close(pdes[1]);
        } else {
            close(pdes[1]);
            if (dup2(pdes[0], STDIN_FILENO) != STDIN_FILENO)
                _exit(127);
            close(pdes[0]);
        }

        /* The command string reaches the shell interpreter here. */
        sink_hook_execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        _exit(127);
    }

    /* Parent. */
    if (read_mode) {
        close(pdes[1]);
        fp = fdopen(pdes[0], "r");
    } else {
        close(pdes[0]);
        fp = fdopen(pdes[1], "w");
    }

    if (fp == NULL) {
        int saved = errno;

        if (read_mode)
            close(pdes[0]);
        else
            close(pdes[1]);
        errno = saved;
    } else if (popen_remember(fp, pid) != 0) {
        if (read_mode)
            close(pdes[0]);
        else
            close(pdes[1]);
        fp = NULL;
    }

    return fp;
}

/* Companion to the reconstructed popen (callee 0x44C514). */
int pclose(FILE *stream)
{
    pid_t pid;
    int   status;

    pid = popen_forget(stream);

    if (fclose(stream) != 0)
        return -1;

    if (pid == (pid_t)-1) {
        errno = ECHILD;
        return -1;
    }

    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            status = -1;
            break;
        }
    }

    return status;
}

/* ------------------------------------------------------------------ */
/* Entry function: sub_424FC4 @ 0x424FC4                              */
/*                                                                     */
/* Control flow, branch order, source propagation and sink-argument    */
/* construction preserved from the decompile:                          */
/*   - popen(a1, "r") opens the command for reading                    */
/*   - on success: bounded loop copying up to a3-1 bytes into a2,      */
/*     using the inlined fgetc fast path (read cursor vs read end),    */
/*     breaking on EOF (v4 == -1); NUL-terminate, pclose, strip a      */
/*     trailing newline, return 0                                      */
/*   - on failure: empty string in a2, return -1                       */
/* ------------------------------------------------------------------ */

int sub_424FC4(int a1, _BYTE *a2, int a3)
{
    _DWORD *v8;   /* file handle returned by popen (FILE *) */
    _BYTE *v3;             /* $v1 */
    int v4;                /* $v0 */
    unsigned int i;        /* [sp+18h] */
    int v7;                /* [sp+18h] */

    v8 = (_DWORD *)sink_hook_popen((const char *)(uintptr_t)a1, "r");
    if (v8)
    {
        for (i = 0; i < (unsigned int)(a3 - 1); ++i)
        {
            if (v8[13])
            {
                if (v8[4] >= v8[6])
                {
                    v4 = _fgetc_unlocked((FILE *)v8);
                }
                else
                {
                    v3 = (_BYTE *)(uintptr_t)v8[4];
                    v4 = *v3;
                    v8[4] = (_DWORD)(uintptr_t)(v3 + 1);
                }
            }
            else
            {
                v4 = fgetc((FILE *)v8);
            }
            if (v4 == -1)
                break;
            a2[i] = v4;
        }
        a2[i] = 0;
        pclose((FILE *)v8);
        v7 = strlen((const char *)a2);
        if (a2[v7 - 1] == 10)
            a2[v7 - 1] = 0;
        return 0;
    }
    else
    {
        *a2 = 0;
        return -1;
    }
}


/* firmfuzz: reconstructed bodies backfilled from cache for: _fgetc_unlocked */
int _fgetc_unlocked(FILE *stream)
{
  return fgetc(stream);
}
