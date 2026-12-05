#ifndef crypto_encode_int16_h
#define crypto_encode_int16_h

#define crypto_encode_int16 WEFT_NTRU_NS(encode_int16_encode)

#define crypto_encode_int16_STRBYTES 2
#define crypto_encode_int16_ITEMS 1
#define crypto_encode_int16_ITEMBYTES 2

extern void crypto_encode_int16(unsigned char *,const void *);

#endif
