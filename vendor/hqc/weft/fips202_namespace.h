/*
 * Weft: gives the FIPS 202 functions of fips202.c a namespace, like the rest
 * of the HQC code (see namespace.h), so that each HQC build has its own
 * copy and none clashes with another library's symbols. Included before
 * fips202.h, also into fips202.c (with -include).
 */
#ifndef WEFT_HQC_FIPS202_NAMESPACE_H
#define WEFT_HQC_FIPS202_NAMESPACE_H

#include "namespace.h"

#define shake128_absorb HQC_NS(shake128_absorb)
#define shake128_squeezeblocks HQC_NS(shake128_squeezeblocks)
#define shake128_inc_init HQC_NS(shake128_inc_init)
#define shake128_inc_absorb HQC_NS(shake128_inc_absorb)
#define shake128_inc_finalize HQC_NS(shake128_inc_finalize)
#define shake128_inc_squeeze HQC_NS(shake128_inc_squeeze)
#define shake256_absorb HQC_NS(shake256_absorb)
#define shake256_squeezeblocks HQC_NS(shake256_squeezeblocks)
#define shake256_inc_init HQC_NS(shake256_inc_init)
#define shake256_inc_absorb HQC_NS(shake256_inc_absorb)
#define shake256_inc_finalize HQC_NS(shake256_inc_finalize)
#define shake256_inc_squeeze HQC_NS(shake256_inc_squeeze)
#define shake128 HQC_NS(shake128)
#define shake256 HQC_NS(shake256)
#define sha3_256_inc_init HQC_NS(sha3_256_inc_init)
#define sha3_256_inc_absorb HQC_NS(sha3_256_inc_absorb)
#define sha3_256_inc_finalize HQC_NS(sha3_256_inc_finalize)
#define sha3_256 HQC_NS(sha3_256)
#define sha3_384_inc_init HQC_NS(sha3_384_inc_init)
#define sha3_384_inc_absorb HQC_NS(sha3_384_inc_absorb)
#define sha3_384_inc_finalize HQC_NS(sha3_384_inc_finalize)
#define sha3_384 HQC_NS(sha3_384)
#define sha3_512_inc_init HQC_NS(sha3_512_inc_init)
#define sha3_512_inc_absorb HQC_NS(sha3_512_inc_absorb)
#define sha3_512_inc_finalize HQC_NS(sha3_512_inc_finalize)
#define sha3_512 HQC_NS(sha3_512)

#endif
