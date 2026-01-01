/*
 * Source-to-sink reconstruction.
 *
 *   contract : contract_332ce0089f40
 *   entry    : sub_414464  @ 0x414464   (must_preserve)
 *   sink     : popen       @ 0x43aef0   (must_preserve)
 *
 * sub_414464 reconstructs the IDA decompilation of 0x414464.  It opens a
 * command stream via popen() and pumps bytes read from that stream into an
 * output sink described by the second argument, until EOF.
 *
 * Target ABI is MIPS32 (o32): 4-byte pointers.  struct _IO_FILE below mirrors
 * the field names/offsets the decompiler observed in the firmware's libc:
 *   _IO_write_base @ 0x10, _IO_write_end @ 0x18, _IO_buf_base @ 0x1C,
 *   _chain @ 0x34.
 * The second argument of sub_414464 is the output stream (FILE *); the
 * decompiler's word indices a2[4]=0x10, a2[7]=0x1C, a2[13]=0x34 correspond to
 * _IO_write_base, _IO_buf_base and _chain respectively.
 */

#include <sys/types.h>
#include <unistd.h>
#include <stdint.h>

/* ---- IDA primitive type aliases ---- */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_332ce0089f40/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef unsigned char _BYTE;
typedef unsigned int  _DWORD;

/* The decompiler emits the IDA calling-convention qualifier on several call
 * expressions.  It has no meaning for the recovered semantics on this target;
 * neutralise it so the recovered expressions compile unchanged. */
#ifndef __fastcall
#define __fastcall
#endif

/* ---- Firmware _IO_FILE layout (MIPS32, 4-byte pointers) ---- */
typedef struct _IO_FILE FILE;

struct _IO_FILE
{
    int              _flags;            /* 0x00 */
    char            *_IO_read_ptr;      /* 0x04 */
    char            *_IO_read_end;      /* 0x08 */
    char            *_IO_read_base;     /* 0x0C */
    char            *_IO_write_base;    /* 0x10 */
    char            *_IO_write_ptr;     /* 0x14 */
    char            *_IO_write_end;     /* 0x18 */
    char            *_IO_buf_base;      /* 0x1C */
    char            *_IO_buf_end;       /* 0x20 */
    char            *_IO_save_base;     /* 0x24 */
    char            *_IO_backup_base;   /* 0x28 */
    char            *_IO_save_end;      /* 0x2C */
    void            *_markers;          /* 0x30 */
    struct _IO_FILE *_chain;            /* 0x34 */
    int              _fileno;           /* 0x38 */
    int              _flags2;           /* 0x3C */
};

/* ---- libc helpers used on the recovered path ---- */
extern int   pclose(FILE *stream);
extern int   fgetc(FILE *stream);
extern int   fputc(int c, FILE *stream);
extern FILE *fdopen(int fd, const char *mode);
extern FILE *sink_hook_popen(const char *command, const char *type);

/* ---- reconstructed internal unlocked stdio helpers ---- */
int _fgetc_unlocked(FILE *stream)
{
  int c;

  if ( stream->_IO_read_ptr < stream->_IO_read_end )
  {
    c = (unsigned char)*stream->_IO_read_ptr;
    stream->_IO_read_ptr++;
    return c;
  }
  return -1;
}

int _fputc_unlocked(int c, FILE *stream)
{
  if ( stream->_IO_write_ptr < stream->_IO_write_end )
  {
    *stream->_IO_write_ptr = (char)c;
    stream->_IO_write_ptr++;
    return (unsigned char)c;
  }
  return -1;
}

/* ====================================================================== */
/*  sub_414464  @ 0x414464  (entry)                                     */
/* ====================================================================== */
int __fastcall sub_414464(const char *a1, FILE *a2)
{
  FILE *v3; // $v0
  int v4; // $v1
  FILE *v5; // $s0
  _BYTE *v6; // $v1
  char *IO_write_base; // $v0
  char *v8; // $v1
  int v9; // $v0

  v3 = sink_hook_popen(a1, "r");
  v4 = -1;
  v5 = v3;
  if ( v3 )
  {
    while ( 1 )
    {
      if ( v5->_chain )
      {
        IO_write_base = v5->_IO_write_base;
        v8 = IO_write_base + 1;
        if ( IO_write_base < v5->_IO_write_end )
        {
          v9 = (unsigned char)*IO_write_base;
          v5->_IO_write_base = v8;
          goto LABEL_3;
        }
        v9 = _fgetc_unlocked(v5);
      }
      else
      {
        v9 = fgetc(v5);
      }
      if ( v9 == -1 )
      {
        pclose(v5);
        return 0;
      }
LABEL_3:
      if ( a2->_chain )
      {
        v6 = (_BYTE *)a2->_IO_write_base;
        if ( (uintptr_t)v6 >= (uintptr_t)a2->_IO_buf_base )
        {
          _fputc_unlocked(v9, a2);
        }
        else
        {
          *v6 = v9;
          a2->_IO_write_base = (char *)(v6 + 1);
        }
      }
      else
      {
        fputc(v9, a2);
      }
    }
  }
  return v4;
}

/* ====================================================================== */
/*  popen  @ 0x43aef0  (sink endpoint)                                   */
/*                                                                       */
/*  The export for 0x43aef0 is an import stub (.extern popen) with no    */
/*  body in the firmware, so the sink is reconstructed as a faithful     */
/*  POSIX popen(): spawn "/bin/sh -c <command>" with the pipe wired to   */
/*  the requested direction and hand the fd back as a stream.  The       */
/*  command string is exactly the source value propagated by the entry   */
/*  function; it is preserved verbatim as the shell argument.            */
/* ====================================================================== */
FILE *sink_hook_popen(const char *command, const char *type)
{
  int pdes[2];
  pid_t pid;

  if ( pipe(pdes) < 0 )
    return (FILE *)0;

  pid = fork();
  if ( pid < 0 )
  {
    close(pdes[0]);
    close(pdes[1]);
    return (FILE *)0;
  }

  if ( pid == 0 )
  {
    /* child: wire the appropriate end of the pipe onto stdio and exec. */
    if ( type[0] == 'r' )
    {
      close(pdes[0]);
      if ( pdes[1] != STDOUT_FILENO )
      {
        dup2(pdes[1], STDOUT_FILENO);
        close(pdes[1]);
      }
    }
    else
    {
      close(pdes[1]);
      if ( pdes[0] != STDIN_FILENO )
      {
        dup2(pdes[0], STDIN_FILENO);
        close(pdes[0]);
      }
    }

    sink_hook_execl("/bin/sh", "sh", "-c", command, (char *)0);
    _exit(127);
  }

  /* parent: keep the end that matches the requested stream direction. */
  if ( type[0] == 'r' )
  {
    close(pdes[1]);
    return fdopen(pdes[0], type);
  }

  close(pdes[0]);
  return fdopen(pdes[1], type);
}
