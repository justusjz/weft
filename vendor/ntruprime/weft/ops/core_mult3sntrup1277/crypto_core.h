#ifndef crypto_core_h
#define crypto_core_h

#define crypto_core CRYPTO_NAMESPACE(core)

#define crypto_core_mult3sntrup1277_OUTPUTBYTES 1277
#define crypto_core_mult3sntrup1277_INPUTBYTES 1277
#define crypto_core_mult3sntrup1277_KEYBYTES 1277
#define crypto_core_mult3sntrup1277_CONSTBYTES 0
#define crypto_core_OUTPUTBYTES 1277
#define crypto_core_INPUTBYTES 1277
#define crypto_core_KEYBYTES 1277
#define crypto_core_CONSTBYTES 0

extern void crypto_core(unsigned char *,const unsigned char *,const unsigned char *,const unsigned char *);

#endif
