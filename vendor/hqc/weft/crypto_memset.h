/*
 * Weft: replaces liboqs's crypto_memset.h shim (OQS_MEM_cleanse).
 */
#ifndef HQC_CRYPTO_MEMSET_H
#define HQC_CRYPTO_MEMSET_H

#include <stddef.h>

#include "namespace.h"

#define memset_zero HQC_NS(memset_zero)

/* Zero memory in a way the compiler can't optimize away. */
void memset_zero(void *ptr, size_t len);

#endif
