/*
 * Weft: replaces librandombytes. Randomness comes from Weft (Rust), which
 * fills the buffer from the system's random number generator and aborts
 * if it can't.
 */
#ifndef randombytes_h
#define randombytes_h

#define randombytes weft_ntru_randombytes

extern void randombytes(void *, long long);

#endif
