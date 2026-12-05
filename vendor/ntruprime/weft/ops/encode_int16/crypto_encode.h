#ifndef crypto_encode_h
#define crypto_encode_h

#define crypto_encode CRYPTO_NAMESPACE(encode)

#define crypto_encode_int16_STRBYTES 2
#define crypto_encode_int16_ITEMS 1
#define crypto_encode_int16_ITEMBYTES 2
#define crypto_encode_STRBYTES 2
#define crypto_encode_ITEMS 1
#define crypto_encode_ITEMBYTES 2

extern void crypto_encode(unsigned char *,const void *);

#endif
