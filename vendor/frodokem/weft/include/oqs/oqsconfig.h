/*
 * Weft: replaces the oqsconfig.h that liboqs's CMake build generates, with
 * the settings of its default build, for eFrodoKEM-976-SHAKE only: on
 * x86-64 a "dist" build (portable, AVX2 and AVX-512 code, chosen at
 * runtime), elsewhere portable code.
 *
 * On Windows, like liboqs's Windows build: no SHA-3 assembly (it is
 * written for the System V calling convention and ELF), so SHA-3 is the
 * portable code; Frodo's own AVX2 code (C) is still chosen at runtime.
 * pthread_once comes from weft/win32/pthread.h there. On macOS (Mach-O),
 * without the assembly as well.
 */
#ifndef OQS_CONFIG_H
#define OQS_CONFIG_H

#define OQS_ENABLE_KEM_efrodokem_976_shake 1
#define OQS_USE_PTHREADS 1

#if defined(__x86_64__)
#define OQS_DIST_X86_64_BUILD 1
#if !defined(_WIN32) && !defined(__APPLE__)
#define OQS_ENABLE_SHA3_xkcp_low_avx2 1
#define OQS_USE_SHA3_AVX512VL 1
#endif
#endif

#endif
