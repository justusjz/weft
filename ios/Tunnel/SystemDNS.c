#include "SystemDNS.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <resolv.h>
#include <stdio.h>
#include <string.h>

int weft_system_dns(char *text, size_t size) {
    struct __res_state state;
    union res_sockaddr_union servers[MAXNS];
    size_t used = 0;
    int written = 0;

    if (size == 0) {
        return 0;
    }
    text[0] = '\0';
    memset(&state, 0, sizeof state);
    if (res_ninit(&state) != 0) {
        return 0;
    }
    int count = res_getservers(&state, servers, MAXNS);
    for (int i = 0; i < count && i < MAXNS; i++) {
        char address[INET6_ADDRSTRLEN];
        char line[INET6_ADDRSTRLEN + 16];
        if (servers[i].sin.sin_family == AF_INET) {
            if (inet_ntop(AF_INET, &servers[i].sin.sin_addr, address, sizeof address) == NULL) {
                continue;
            }
            snprintf(line, sizeof line, "%s\n", address);
        } else if (servers[i].sin.sin_family == AF_INET6) {
            if (inet_ntop(AF_INET6, &servers[i].sin6.sin6_addr, address, sizeof address) == NULL) {
                continue;
            }
            if (IN6_IS_ADDR_LINKLOCAL(&servers[i].sin6.sin6_addr)) {
                snprintf(line, sizeof line, "%s%%%u\n", address, (unsigned)servers[i].sin6.sin6_scope_id);
            } else {
                snprintf(line, sizeof line, "%s\n", address);
            }
        } else {
            continue;
        }
        size_t length = strlen(line);
        if (used + length + 1 > size) {
            break;
        }
        memcpy(text + used, line, length + 1);
        used += length;
        written++;
    }
    res_ndestroy(&state);
    return written;
}
