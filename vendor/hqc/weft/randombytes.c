/*
 * Weft: replaces liboqs's oqs_glue.c. Randomness comes from Weft (Rust),
 * which fills the buffer from the system's random number generator.
 */
#include <stddef.h>
#include <stdint.h>

#include "randombytes_fallible.h"

int weft_hqc_randombytes(uint8_t *out, size_t outlen);

int randombytes_fallible(uint8_t *out, size_t outlen) {
    return weft_hqc_randombytes(out, outlen);
}
