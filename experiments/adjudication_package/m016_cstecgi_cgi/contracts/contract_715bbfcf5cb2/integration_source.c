/*
 * Reconstruction of f_read (0x4346c0)  [entry function, must_preserve]
 *
 * Source-to-sink path:  f_read -> open (0x44ecb8, imported libc symbol).
 *
 * Sink note: the export for 0x44ecb8 is "44ECB8: .extern open" (the
 * decompiler produced no body), so `open` is the imported libc open().
 * The sink call is preserved as open(a1, 0) with exactly two arguments
 * ($a0 = path, $a1 = 0; no mode argument).
 *
 * The decompiler emitted `__fastcall`; on MIPS the arguments already arrive
 * in $a0-$a3, so that attribute carries no source semantics and is omitted.
 * The body mirrors 4346C0.c / 4346C0.asm, including the tail loop that strips
 * trailing LF/CR bytes from the read buffer.
 */

#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m016_cstecgi_cgi/contracts/contract_715bbfcf5cb2/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int f_read(const char *a1, char *a2, int a3, int a4)
{
  int v7;    /* $v0 - open() fd */
  int v8;    /* $s1 - saved fd */
  int v9;    /* $s0 - read() result / return value */
  char *v10; /* $s2 - cursor into destination buffer */
  int v11;   /* $v0 - remaining count in tail loop */
  char v12;  /* $v1 - byte inspected at cursor-1 */

  v7 = sink_hook_open(a1, 0);
  v8 = v7;
  if ( v7 < 0 )
    return -1;
  lseek(v7, a3, 0);
  v9 = read(v8, a2, a4);
  close(v8);
  v10 = a2 + v9;
  if ( v9 <= 0 )
    return v9;
  v11 = v9;
  while ( 1 )
  {
    v12 = *(v10 - 1);
    --v11;
    if ( v12 != 10 && v12 != 13 )
      break;
    *--v10 = 0;
    if ( v11 <= 0 )
      return v9;
  }
  return v9;
}
