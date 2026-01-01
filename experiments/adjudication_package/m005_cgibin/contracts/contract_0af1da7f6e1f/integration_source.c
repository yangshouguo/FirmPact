/*
 * func-name: sub_40F5A0
 * func-address: 0x40f5a0
 * role: entry of the source-to-sink path.
 * callers: none
 * callees: 0x40f290
 *
 * The only call in this function is the five-argument callsite
 * `sub_40F290(200, a1, a2, 0, 0);`. Argument count, order and the constant
 * status code are preserved as recovered (recovery_status: complete).
 */

int sub_40F290(int a1, const char *a2, const char *a3, const char *a4, const char *a5);

int sub_40F5A0(const char *a1, const char *a2)
{
  sub_40F290(200, a1, a2, 0, 0);
  return 0;
}
