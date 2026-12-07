/*
 * Weft: the few functions of liboqs's common code (src/common/common.c,
 * src/common/rand/rand.c) that eFrodoKEM and SHA-3 use. Randomness and the
 * CPU's features come from Weft (src/controlplane/frodo.rs): it aborts if
 * the system's random number generator fails, like liboqs, and detects
 * AVX2 and AVX-512 like liboqs (also requiring AVX-512VL, which liboqs's
 * AVX-512 code uses).
 */
#define _POSIX_C_SOURCE 200112L /* posix_memalign */

#include <stdlib.h>
#include <string.h>

#include <oqs/oqs.h>

void weft_frodo_randombytes(uint8_t *out, size_t len);
/* 0: neither, 1: AVX2, 2: AVX2 and AVX-512 */
int weft_frodo_cpu_level(void);

int OQS_CPU_has_extension(OQS_CPU_EXT ext) {
    switch (ext) {
    case OQS_CPU_EXT_AVX2:
        return weft_frodo_cpu_level() >= 1;
    case OQS_CPU_EXT_AVX512:
        return weft_frodo_cpu_level() >= 2;
    default:
        /* nothing else is asked for; without it, the portable code runs */
        return 0;
    }
}

void OQS_randombytes(uint8_t *random_array, size_t bytes_to_read) {
    weft_frodo_randombytes(random_array, bytes_to_read);
}

/* a volatile function pointer, so that the compiler can't drop the call */
static void *(*const volatile memset_volatile)(void *, int, size_t) = memset;

void OQS_MEM_cleanse(void *ptr, size_t len) {
    if (ptr != NULL) {
        memset_volatile(ptr, 0, len);
    }
}

#if defined(_WIN32)
#include <malloc.h>

void *OQS_MEM_aligned_alloc(size_t alignment, size_t size) {
    return _aligned_malloc(size, alignment);
}

void OQS_MEM_aligned_free(void *ptr) {
    _aligned_free(ptr);
}
#else
void *OQS_MEM_aligned_alloc(size_t alignment, size_t size) {
    void *ptr = NULL;
    if (posix_memalign(&ptr, alignment, size) != 0) {
        return NULL;
    }
    return ptr;
}

void OQS_MEM_aligned_free(void *ptr) {
    free(ptr);
}
#endif

void OQS_MEM_aligned_secure_free(void *ptr, size_t len) {
    OQS_MEM_cleanse(ptr, len);
    OQS_MEM_aligned_free(ptr);
}
