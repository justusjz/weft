#ifndef crypto_decode_int16_h
#define crypto_decode_int16_h

#define crypto_decode_int16 WEFT_NTRU_NS(decode_int16_decode)

#define crypto_decode_int16_STRBYTES 2
#define crypto_decode_int16_ITEMS 1
#define crypto_decode_int16_ITEMBYTES 2

extern void crypto_decode_int16(void *,const unsigned char *);

#endif
