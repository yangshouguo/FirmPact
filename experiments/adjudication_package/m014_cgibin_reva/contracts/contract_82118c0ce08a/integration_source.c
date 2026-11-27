/*
 * Reconstruction of source-to-sink path.
 * entry: sub_403400 (0x403400)
 * sink:  open (0x43bfd4)   -- libc/libcall, declared via <fcntl.h>
 *
 * Preserved control flow, data flow, labels, cleanup and sink-argument
 * construction of sub_403400: the caller-supplied path `a1` flows directly
 * into open(a1, 0) (O_RDONLY) at the top of the function, enabling arbitrary
 * file read whose contents are streamed to the FILE* `a2`.
 */

#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/types.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_82118c0ce08a/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int sub_403400(const char *a1, FILE *a2)
{
  int v3; // $v0
  int v4; // $s0
  int fd; // $s1
  signed int v6; // $v0
  signed int v7; // $s0
  char *v8; // $v0
  char *v9; // $s3
  char *v10; // $s4
  size_t v11; // $s2
  size_t v12; // $v0
  char *v13; // $s2
  ssize_t v14; // $v0
  ssize_t v15; // $s3
  size_t v16; // $s4
  char *v17; // $s5
  size_t v18; // $v0
  int v19; // $s0
  int result; // $v0

  v4 = -1;
  v3 = sink_hook_open(a1, 0);
  fd = v3;
  if ( v3 != -1 )
  {
    v6 = lseek(v3, 0, 2);
    v7 = v6;
    if ( v6 > 0 )
    {
      v8 = (char *)mmap(0, v6, 1, 1, fd, 0);
      v9 = v8;
      if ( v8 != (char *)-1 )
      {
        v10 = v8;
        v11 = v7;
        puts("\r");
        while ( 1 )
        {
          v12 = fwrite(v10, 1u, v11, a2);
          v11 -= v12;
          v10 += v12;
          if ( !v12 )
            break;
          if ( !v11 )
            goto LABEL_9;
        }
        v11 = -1;
LABEL_9:
        munmap(v9, v7);
        if ( !v11 )
          goto LABEL_19;
      }
      v13 = (char *)malloc(0x400u);
      if ( v13 )
      {
        puts("\r");
        lseek(fd, 0, 0);
        while ( 1 )
        {
          v14 = read(fd, v13, 0x400u);
          v15 = v14;
          if ( v14 < 0 )
            break;
          v16 = v14;
          v17 = v13;
          while ( v16 )
          {
            v18 = fwrite(v17, 1u, v16, a2);
            v17 += v18;
            v16 -= v18;
            if ( !v18 )
              goto LABEL_25;
          }
          v7 -= v15;
          if ( v7 <= 0 )
          {
            v19 = 0;
            goto LABEL_26;
          }
          if ( !v15 )
          {
            v19 = -1;
            goto LABEL_26;
          }
        }
LABEL_25:
        v19 = -1;
LABEL_26:
        free(v13);
        if ( v19 )
        {
          v4 = -1;
LABEL_21:
          result = v4;
          if ( !fd )
            return result;
          goto LABEL_22;
        }
LABEL_19:
        v4 = 0;
        goto LABEL_21;
      }
    }
    v4 = -1;
    goto LABEL_21;
  }
LABEL_22:
  close(fd);
  return v4;
}
