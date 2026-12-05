/*
 * Weft: the secure memset of HQC's reference code (src/common/crypto_memset.c),
 * with the function pointer made static.
 */
#include <string.h>

#include "crypto_memset.h"

static void *(*const volatile memset_volatile)(void *, int, size_t) = memset;

void memset_zero(void *ptr, size_t len) {
    memset_volatile(ptr, 0, len);
}
