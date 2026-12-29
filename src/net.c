/* The socket code that is the same everywhere. */
#include "net.h"

#include <errno.h>

bool net_is_self_connection(NetSocket s)
{
    struct sockaddr_storage local, peer;
    socklen_t local_len = sizeof local, peer_len = sizeof peer;

    if (getsockname(s, (struct sockaddr *)&local, &local_len) != 0 ||
        getpeername(s, (struct sockaddr *)&peer, &peer_len) != 0 ||
        local.ss_family != peer.ss_family)
        return false;

    if (local.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const void *)&local, *b = (const void *)&peer;
        return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
    }
    const struct sockaddr_in6 *a = (const void *)&local, *b = (const void *)&peer;
    return a->sin6_port == b->sin6_port &&
           IN6_ARE_ADDR_EQUAL(&a->sin6_addr, &b->sin6_addr);
}

bool net_is_shortage(int error)
{
    return error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM ||
           error == EADDRNOTAVAIL || error == EAGAIN;
}

void net_send_to(NetSocket s, const void *data, size_t len, const struct sockaddr_in *to)
{
    sendto(s, data, len, 0, (const struct sockaddr *)to, sizeof *to);
}

size_t net_receive(NetSocket s, void *data, size_t size, struct sockaddr_in *from, int ms)
{
    fd_set set;
    struct timeval wait = { .tv_sec = ms / 1000, .tv_usec = ms % 1000 * 1000 };
    socklen_t from_len = sizeof *from;

#ifndef _WIN32
    if (s >= FD_SETSIZE)
        return 0;
#endif
    FD_ZERO(&set);
    FD_SET(s, &set);
    if (select((int)s + 1, &set, NULL, NULL, &wait) <= 0)
        return 0;
    long len = (long)recvfrom(s, data, size, 0, (struct sockaddr *)from, &from_len);
    return len > 0 ? (size_t)len : 0;
}
