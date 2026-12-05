#ifndef crypto_decode_h
#define crypto_decode_h

#define crypto_decode CRYPTO_NAMESPACE(decode)

#define crypto_decode_int16_STRBYTES 2
#define crypto_decode_int16_ITEMS 1
#define crypto_decode_int16_ITEMBYTES 2
#define crypto_decode_STRBYTES 2
#define crypto_decode_ITEMS 1
#define crypto_decode_ITEMBYTES 2

extern void crypto_decode(void *,const unsigned char *);

#endif
