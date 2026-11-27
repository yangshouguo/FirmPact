/*
 * Reconstruction of source-to-sink path for contract_4dd0a36f00b0
 *
 *   fileRead (0x443c98)  ->  open (0x58c4dc, imported libc sink)
 *
 * The taint source is `file`, the first argument of fileRead. It flows
 * directly into `open(file, 0)` with oflag == 0 (O_RDONLY). The remaining
 * control flow (memset, read, close) and the -1 error path are preserved.
 *
 * `open` at 0x58c4dc has no recoverable body: the decompiler returned None
 * and the disassembly export is `.extern open`, i.e. an imported libc
 * symbol resolved through the GOT. Its ABI contract is therefore expressed
 * by the libc prototype supplied via <fcntl.h>, which is the observable
 * behaviour the sink embodies (open(path, O_RDONLY) -> fd or -1). No
 * semantics are invented here beyond that declared prototype.
 */

#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/types.h>

/* int fileRead(char *file, void *buf, size_t a3);  -- 0x443c98 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_4dd0a36f00b0/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
int fileRead(char *file, void *buf, size_t a3);

/*
 * fileRead -- sink wrapper.
 * 0x443c98. Callees: memset (0x58c3cc), read (0x58c44c), open (0x58c4dc).
 *
 * Register/calling-convention bindings recovered from 443C98.asm:
 *   $a0 = file  ($s0)  -> open(file, 0)
 *   $a1 = buf   ($s1)  -> memset(buf,...), read(fd, buf, ...)
 *   $a2 = a3    ($s2)  -> memset/read size
 *   $v0 = result; default -1, else close(fd) return value.
 */
int fileRead(char *file, void *buf, size_t a3)
{
  int v6;       /* $s0 : fd returned by open */
  int result;   /* $v0 : function result */

  memset(buf, 0, a3);
  v6 = sink_hook_open(file, 0);          /* sink: file (tainted) is the path argument */
  result = -1;
  if ( v6 != -1 )
  {
    read(v6, buf, a3);
    return close(v6);
  }
  return result;
}

/*
 * secclock -- linkable caller of fileRead (0x443d48).
 * Reconstructed from its decompile; present to keep the link closure intact.
 */
unsigned int secclock(void)
{
  char *v0;               /* $v0 */
  char *endptr;           /* [sp+18h] BYREF */
  char dest[24];          /* [sp+1Ch] BYREF */
  char buf[32];           /* [sp+34h] BYREF */
  char s[104];            /* [sp+54h] BYREF */

  strcpy(dest, "/tmp/uptime_cwmp.txt");
  sprintf(s, "cat /proc/uptime > %s", dest);
  system(s);
  fileRead(dest, buf, 0x1Eu);
  v0 = strtok(buf, " ");
  return strtoul(v0, &endptr, 0);
}
