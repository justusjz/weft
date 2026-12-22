#ifndef WEFT_SYSTEM_DNS_H
#define WEFT_SYSTEM_DNS_H

#include <stddef.h>

// The network's DNS servers, one per line, as weft_start takes them, into
// `text`, a C string of at most `size` bytes; how many there are. (In C: Swift
// doesn't get at <resolv.h>'s macros, and its structs differ by system.)
int weft_system_dns(char *text, size_t size);

#endif
