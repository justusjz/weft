#ifndef crypto_hash_sha512_h
#define crypto_hash_sha512_h

#define crypto_hash_sha512 WEFT_NTRU_NS(hash_sha512_hash)

#define crypto_hash_sha512_BYTES 64

extern void crypto_hash_sha512(unsigned char *,const unsigned char *,long long);

#endif
