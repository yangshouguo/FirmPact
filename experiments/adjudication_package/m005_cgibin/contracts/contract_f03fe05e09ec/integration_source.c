/*
 * func-name: sub_40F468
 * func-address: 0x40f468
 * export-type: decompile
 * callers: none
 * callees: 0x40f290
 *
 * Entry function of the source-to-sink path. It forwards the two
 * attacker-reachable string arguments into the SOAP response builder
 * sub_40F290 with status code 200, and passes two null arguments for the
 * optional (a4, a5) body/member slots.
 *
 * ABI (mips o32): a0 = code, a1 = a1, a2 = a2, a3 = 0, stack[0x10] = 0.
 * The assembly places the 5th argument on the stack:
 *   40F46C..40F488: li $a0,0xC8 ; $a1=$a1 ; $a2=$a2 ; $a3=0 ; sw $zero,0x10($sp)
 */

#include "recon.h"

int sub_40F468(const char *a1, const char *a2)
{
  sub_40F290(200, a1, a2, 0, 0);
  return 0;
}
