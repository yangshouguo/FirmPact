/*
 * libFuzzer driver for entry function sub_41C608 (contract_512dc1d606f1).
 *
 * Entry:  ssize_t sub_41C608(struct httpd_conn *conn, const void *buf,
 *                            size_t len, int flags);
 *
 * sub_41C608 is a connection-aware socket writer:
 *   - conn->mode (offset +0x04) == 0  -> send(conn->fd, buf, len, flags)
 *   - conn->mode != 0 && conn->peer_valid (offset +0x78) != 0
 *        -> sendto(conn->fd, buf, len, flags, conn+0x76, 0x6E)
 *   - otherwise returns -1
 *
 * The connection context is reconstructed with explicit byte offsets so the
 * overlapping sockaddr block (+0x76, 110 bytes) and the peer-valid byte
 * (+0x78) are not disturbed.  The context lives in real stack storage; no
 * extern/global pointer address is used as backing storage.
 *
 * Testcase framing (single byte stream, "bytes" input channel):
 *   [0, 256)        conn context (fd, mode, peer sockaddr, peer_valid)
 *   [256, 260)      flags (int, little-endian)
 *   [260, Size)     payload passed as buf/len to send/sendto
 *
 * Missing trailing bytes are treated as absent; missing leading bytes pad the
 * conn context with zeroes.  No env, stdin, or filesystem state is modeled
 * (the firmware state model reports no env vars or filesystem fixtures).
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>

#define HTTPD_CONN_SIZE 256u

/*
 * Connection context storage.  The entry function only touches fields via
 * explicit byte offsets (fd@0x00, mode@0x04, sockaddr@0x76 len 110,
 * peer_valid@0x78), so a raw byte buffer of sufficient size is the true
 * storage shape.
 */
#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_512dc1d606f1/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
struct httpd_conn {
  unsigned char raw[HTTPD_CONN_SIZE];
};

/* Entry prototype matching the reconstructed definition. */
ssize_t sub_41C608(struct httpd_conn *conn, const void *buf, size_t len,
                   int flags);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    firmfuzz_set_current_input((const unsigned char *)Data, Size);
  struct httpd_conn conn;
  int flags = 0;
  const uint8_t *payload;
  size_t payload_len;
  size_t off = 0;

  memset(&conn, 0, sizeof(conn));

  /* conn context: first min(Size, HTTPD_CONN_SIZE) bytes. */
  if (Size >= sizeof(conn)) {
    memcpy(conn.raw, Data, sizeof(conn));
    off = sizeof(conn);
  } else {
    memcpy(conn.raw, Data, Size);
    off = Size;
  }

  /* flags: next 4 bytes, only when fully present. */
  if (Size - off >= sizeof(flags)) {
    memcpy(&flags, Data + off, sizeof(flags));
    off += sizeof(flags);
  }

  /* payload: everything remaining; may be empty. */
  payload = Data + off;
  payload_len = Size - off;

  (void)sub_41C608(&conn, payload, payload_len, flags);
  return 0;
}
