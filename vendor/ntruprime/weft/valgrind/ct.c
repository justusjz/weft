/*
 * Weft: only built with WEFT_VALGRIND=1, for the constant-time check (see
 * vendor/README.md). Memcheck reports every branch and memory access that
 * depends on bytes marked secret (undefined), like libntruprime's own
 * tests.
 */
#include <stddef.h>
#include <valgrind/memcheck.h>

void weft_ct_secret(void *p, size_t len) {
    VALGRIND_MAKE_MEM_UNDEFINED(p, len);
}

void weft_ct_public(void *p, size_t len) {
    VALGRIND_MAKE_MEM_DEFINED(p, len);
}
