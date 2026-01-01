/*
 * Reconstruction for contract_628d1317fed0
 * entry_function : sub_41B590  (0x41B590)
 * sink_function  : vsnprintf   (0x436CCC)
 *
 * Source-to-sink path:
 *   sub_41B590  --(vsnprintf, variadic)-->  [sink: vsnprintf]
 *   sub_41B590  --(lrgdb_get)-->            lrgdb_get
 *   lrgdb_get   --(sub_41AD80)-->           sub_41AD80
 *   lrgdb_get   --(sub_41B180)-->           sub_41B180
 *
 * MIPS o32 ABI; IDA "__fastcall" annotations are ignored (all arguments are
 * passed on the stack per o32). Every on-path function is reconstructed from
 * its supplied decompile/assembly with control flow, data flow, guards and
 * sink-argument construction preserved.
 */

#include <stdio.h>
#include <stdarg.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/select.h>

/*
 * Global receive buffer written by sub_41B180 (byte_4367C0, 0x400 bytes).
 * Preserved as a real writable global: it is the storage the callee fills via
 * read() and then flushes with fwrite().
 */
char byte_4367C0[0x400];

/* ------------------------------------------------------------------ */
/* sub_41AD80 : 0x41AD80                                              */
/*                                                                     */
/* Builds the 12-byte request header (field0 = a2, field1 = a5,        */
/* field2 = a3) on the stack and writes it, then writes the payload    */
/* a4 of length a5. Returns 0 on success, -1 on any short/failed write.*/
/* ------------------------------------------------------------------ */
struct lrgdb_hdr {
  unsigned short field0; /* [sp+18h] <- a2  */
  unsigned short field1; /* [sp+1Ah] <- a5  */
  unsigned int   field2; /* [sp+1Ch] <- a3  */
  unsigned int   field3; /* [sp+20h] uninitialized; still emitted by the 0xC-byte write */
};

int sub_41AD80(int a1, short a2, int a3, const void *a4, unsigned short a5)
{
  ssize_t v6;  /* $v0 */
  int v8;      /* $v1 */
  ssize_t v9;  /* $v0 */
  struct lrgdb_hdr buf;

  buf.field0 = a2;
  buf.field1 = a5;
  buf.field2 = a3;

  v6 = write(a1, &buf, 0xCu);
  v8 = -1;
  if (v6 > 0)
  {
    v9 = write(a1, a4, a5);
    v8 = 0;
    if (v9 <= 0)
      return -1;
  }
  return v8;
}

/* ------------------------------------------------------------------ */
/* sub_41B180 : 0x41B180                                              */
/*                                                                     */
/* select()/read() loop: zeroes the fd_set, sets bit `fd`, blocks in   */
/* select(), then reads a 0x400-byte chunk into byte_4367C0 and flushes */
/* it to the FILE* stream. A final read() <= 0 terminates the loop.    */
/* ------------------------------------------------------------------ */
ssize_t sub_41B180(unsigned int fd, FILE *s)
{
  __fd_mask *v2;        /* $s0 : pointer to the fd_set word for `fd` */
  int v5;               /* $s4 : 1 << fd                             */
  int v6;               /* $s5 : fd + 1 (select nfds)                */
  fd_set *i;            /* $v0                                       */
  bool v8;              /* dc                                        */
  ssize_t result;       /* $v0                                       */
  size_t v10;           /* $v0                                       */
  fd_set readfds;       /* [sp+20h] BYREF                            */
  char v12;             /* [sp+A0h] BYREF : end marker for fd_set clear */

  v2 = &readfds.__fds_bits[fd >> 5];
  v5 = 1 << fd;
  v6 = fd + 1;

  for (i = &readfds; ; i = &readfds)
  {
    while (1)
    {
      /* Clear the whole fd_set (128 bytes) one word at a time. */
      do
      {
        i->__fds_bits[0] = 0;
        i = (fd_set *)((char *)i + 4);
      }
      while (i != (fd_set *)&v12);

      *v2 |= v5;
      v8 = select(v6, &readfds, 0, 0, 0) < 0;

      i = &readfds;
      if (!v8)
      {
        i = &readfds;
        if ((v5 & *v2) != 0)
          break;
      }
    }

    result = read(fd, byte_4367C0, 0x400u);
    if (result <= 0)
      break;

    if (!byte_4367C0[result - 1])
    {
      v10 = strlen(byte_4367C0);
      return fwrite(byte_4367C0, 1u, v10, s);
    }
    fwrite(byte_4367C0, 1u, result, s);
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* lrgdb_get : 0x41B4E8                                               */
/*                                                                     */
/* Sends the NUL-terminated string a3 (plus its terminator) via        */
/* sub_41AD80 using the type byte 1 and selector a2, then optionally   */
/* drains the reply into the FILE* a4 through sub_41B180.              */
/* Returns 0 on success, -1 on send failure.                           */
/* ------------------------------------------------------------------ */
int lrgdb_get(unsigned int fd, int a2, const char *a3, FILE *a4)
{
  short v7;  /* $v0 : strlen(a3) truncated to 16 bits (as in target) */
  int v9;    /* $v0 */
  int v10;   /* $v1 */

  v7 = strlen(a3);
  v9 = sub_41AD80(fd, 1, a2, a3, v7 + 1);
  v10 = -1;
  if (v9 >= 0)
  {
    v10 = 0;
    if (a4)
    {
      sub_41B180(fd, a4);
      return 0;
    }
  }
  return v10;
}

/* ------------------------------------------------------------------ */
/* sub_41B590 : 0x41B590  (entry function, variadic)                  */
/*                                                                     */
/* Variadic entry: formats `format`/... into the 0x200-byte stack      */
/* buffer s with vsnprintf (SINK), submits s through lrgdb_get with    */
/* the 4 required arguments (fd, 0, s, 0), and on success reads the    */
/* caller-supplied buffer. On submission failure returns -1.           */
/*                                                                     */
/* Variadic ABI (mips_o32_asm + callee body): 4 leading fixed args     */
/* (fd, buf, nbytes, format); va_list starts at the 5th argument.      */
/* vsnprintf receives (s, 0x200, format, va).                          */
/* ------------------------------------------------------------------ */
ssize_t sub_41B590(unsigned int fd, void *buf, size_t nbytes, char *format, ...)
{
  int v7;              /* $v0 : lrgdb_get result */
  int v8;              /* $v1 */
  char s[520];         /* [sp+1Ch] BYREF : formatted command buffer */
  va_list va;          /* [sp+248h] BYREF */

  va_start(va, format);
  vsnprintf(s, 0x200u, format, va);
  v7 = lrgdb_get(fd, 0, s, 0);
  v8 = -1;
  if (v7 >= 0)
    return read(fd, buf, nbytes);
  return v8;
}

/*
 * vsnprintf : 0x436CCC  (sink)
 *
 * The export marks this function as `disassembly-fallback` with body
 * `.extern vsnprintf`; it is the toolchain's standard C library sink and has
 * no firmware-side body to reconstruct. It is therefore provided by the
 * platform libc (declared via <stdio.h>):
 *
 *   int vsnprintf(char *str, size_t size, const char *format, va_list ap);
 *
 * Reachability of the sink from sub_41B590 is preserved by the call above;
 * no stub body is fabricated, which would invent sink semantics.
 */
