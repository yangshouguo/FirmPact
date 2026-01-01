/*
 * Reconstruction for contract_512dc1d606f1
 * entry_function : sub_41C608 (0x41C608)
 * sink_function  : send      (0x436E08)
 *
 * Source-to-sink path:
 *   sub_41C608 --(send)-->    [sink: send]     (stream socket, ctx->type == 0)
 *   sub_41C608 --(sendto)-->  sendto           (datagram socket, ctx->type != 0)
 *
 * MIPS o32: all arguments are passed in a0..a3 (the IDA "__fastcall"
 * annotation is an artifact of the export and is not a real calling
 * convention for this ABI, so a plain prototype is used).
 *
 * sub_41C608 is a thin connection-aware socket writer.  It is reconstructed
 * from the supplied decompile and cross-checked against the disassembly at
 * 41C608.asm:
 *
 *   41C61C  lw   $v0, 4($a0)        ; ctx->field_4
 *   41C624  beqz $v0, loc_41C668    ; == 0  -> send() stream path
 *   41C62C  lb   $v0, 0x78($a0)     ; peer-address-valid byte
 *   41C634  beqz $v0, loc_41C684    ; == 0  -> return -1
 *   41C63C  lw   $a0, 0($v1)        ; fd
 *   41C640  addiu $v0, $v1, 0x76    ; addr      = ctx + 0x76
 *   41C648  li   $v0, 0x6E          ; addr_len  = 110
 *   41C64C  la   $t9, sendto
 *   41C654  jalr $t9                ; sendto(fd, buf, len, flags, addr, 110)
 *   41C668  lw   $a0, 0($a0)        ; fd
 *   41C66C  la   $t9, send
 *   41C674  jalr $t9                ; send(fd, buf, len, flags)
 *
 * Control flow, branch order, the fd load, and the exact sink-argument
 * construction (including the addr pointer, the 0x6E address length and the
 * -1 fallthrough result) are preserved below.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>

/*
 * Connection context reached through the entry argument.  The firmware only
 * ever touches the fields at +0x00, +0x04, +0x76 and +0x78; the accesses are
 * kept as explicit byte offsets so the exact overlapping layout (the +0x78
 * byte lies inside the address block starting at +0x76) is not perturbed by
 * compiler padding.
 *
 *   +0x00  int   fd             socket descriptor passed to send/sendto
 *   +0x04  int   mode           0 = stream (send); nonzero = datagram (sendto)
 *   +0x76  blob  peer address   forwarded verbatim as the sockaddr* to sendto
 *   +0x78  char  peer_valid     nonzero => peer address usable for sendto
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_512dc1d606f1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
struct httpd_conn;

ssize_t sub_41C608(struct httpd_conn *conn, const void *buf, size_t len, int flags)
{
  if ( !*(int *)((unsigned char *)conn + 4) )
    return send(*(int *)conn, buf, len, flags);

  if ( *(char *)((unsigned char *)conn + 0x78) )
    return sink_hook_sendto(*(int *)conn, buf, len, flags,
                  (const struct sockaddr *)((unsigned char *)conn + 0x76),
                  0x6Eu);

  return -1;
}

/*
 * send : 0x436E08  (sink)
 *
 * The export marks this function as `disassembly-fallback` with body
 * `.extern send`; it is the toolchain's standard C library socket sink and
 * has no firmware-side body to reconstruct.  It is therefore supplied by the
 * platform libc (declared through <sys/socket.h>):
 *
 *   ssize_t send(int sockfd, const void *buf, size_t len, int flags);
 *
 * Reachability of the sink from sub_41C608 is preserved by the call above;
 * no stub body is fabricated, which would invent sink semantics.
 */
