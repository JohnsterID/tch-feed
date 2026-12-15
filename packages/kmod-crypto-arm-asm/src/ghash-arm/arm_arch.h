/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Stand-in for OpenSSL's arm_arch.h when ghash-armv4.S (generated from
 * OpenSSL 1.1.1's crypto/modes/asm/ghash-armv4.pl, flavour linux32) is
 * assembled in a Linux kernel module or in a host-side test.
 *
 * __ARM_ARCH__ selects the rev/ldm forms of the scalar code. __ARM_MAX_ARCH__
 * is set to 0 so that the NEON functions (gcm_init_neon, gcm_gmult_neon,
 * gcm_ghash_neon) are not assembled: the BCM63138's Cortex-A9 cores have no
 * NEON unit, and kernel code must not touch the VFP/NEON state anyway.
 */
#ifndef GHASH_ARM_ARCH_H
#define GHASH_ARM_ARCH_H

#if defined(__LINUX_ARM_ARCH__)
# define __ARM_ARCH__ __LINUX_ARM_ARCH__
#elif defined(__ARM_ARCH)
# define __ARM_ARCH__ __ARM_ARCH
#else
# error "unknown ARM architecture level"
#endif

#define __ARM_MAX_ARCH__ 0

#endif
