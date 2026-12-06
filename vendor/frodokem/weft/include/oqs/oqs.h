/*
 * Weft: replaces liboqs's umbrella header with the parts eFrodoKEM uses.
 */
#ifndef OQS_H
#define OQS_H

#include <oqs/oqsconfig.h>
#include <oqs/common.h>
#include <oqs/rand.h>
#include <oqs/sha3.h>
#include <oqs/sha3x4.h>

/* only declared (by kem_frodokem.h's OQS_KEM_*_new), never defined */
typedef struct OQS_KEM OQS_KEM;

#endif
