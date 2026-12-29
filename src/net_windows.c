#include "net.h"

#include <errno.h>
#include <mstcpip.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

#ifndef SIO_TCP_INITIAL_RTO
#define SIO_TCP_INITIAL_RTO _WSAIOW(IOC_VENDOR, 17)
#endif

static void start(void)
{
    WSADATA data;
    WSAStartup(MAKEWORD(2, 2), &data);
}

void net_init(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, start);
}

static int to_errno(int error)
{
    switch (error) {
    case 0: return 0;
    case WSAEWOULDBLOCK:
    case WSAEINPROGRESS: return EINPROGRESS;
    case WSAECONNREFUSED: return ECONNREFUSED;
    case WSAECONNRESET: return ECONNRESET;
    case WSAECONNABORTED: return ECONNABORTED;
    case WSAETIMEDOUT: return ETIMEDOUT;
    case WSAEHOSTDOWN:
    case WSAEHOSTUNREACH: return EHOSTUNREACH;
    case WSAENETDOWN:
    case WSAENETUNREACH: return ENETUNREACH;
    case WSAEACCES: return EACCES;
    case WSAEMFILE: return EMFILE;
    case WSAENOBUFS: return ENOBUFS;
    case WSAEADDRINUSE: /* no free port of our own */
    case WSAEADDRNOTAVAIL: return EADDRNOTAVAIL;
    case WSA_NOT_ENOUGH_MEMORY: return ENOMEM;
    case WSAEAFNOSUPPORT: return EAFNOSUPPORT;
    default: return EIO;
    }
}

static int last_error(void)
{
    return to_errno(WSAGetLastError());
}

double net_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

void net_sleep_ms(int ms)
{
    Sleep((DWORD)ms);
}

static void do_not_wait(SOCKET s)
{
    u_long on = 1;
    ioctlsocket(s, FIONBIO, &on);
}

static SOCKET new_socket(int family, int type)
{
    return WSASocketW(family, type, 0, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}

int net_connect(const struct sockaddr *to, socklen_t len, NetSocket *out)
{
    SOCKET s = *out = new_socket(to->sa_family, SOCK_STREAM);
    if (s == INVALID_SOCKET)
        return last_error();
    do_not_wait(s);
    struct linger reset = { .l_onoff = 1, .l_linger = 0 };
    setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&reset, sizeof reset);

    /* See NET_CONNECT_TRIES. */
    TCP_INITIAL_RTO_PARAMETERS once = { .Rtt = TCP_INITIAL_RTO_UNSPECIFIED_RTT,
                                        .MaxSynRetransmissions =
                                            TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS };
    DWORD unused;
    WSAIoctl(s, SIO_TCP_INITIAL_RTO, &once, sizeof once, NULL, 0, &unused, NULL, NULL);
    return connect(s, to, len) == 0 ? 0 : last_error();
}

int net_connect_error(NetSocket s)
{
    int error = 0, len = sizeof error;
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&error, &len) != 0)
        return last_error();
    return to_errno(error);
}

void net_close(NetSocket s)
{
    closesocket(s);
}

int net_socket_limit(int wanted)
{
    return wanted; /* Windows has no limit per program that matters here */
}

NetSocket net_udp(void)
{
    SOCKET s = new_socket(AF_INET, SOCK_DGRAM);
    if (s == INVALID_SOCKET)
        return NET_NO_SOCKET;
    do_not_wait(s);
    /* Otherwise one "port unreachable" reply makes the next receive fail. */
    BOOL off = FALSE;
    DWORD unused;
    WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &off, sizeof off, NULL, 0, &unused, NULL, NULL);
    return s;
}

/* WSAPoll() reads the whole list anyway, so the list is kept without gaps. */
struct NetWaiter {
    int n;
    int *slot_at;     /* by place in the list */
    int *place_of;    /* by slot */
    WSAPOLLFD fds[];
};

NetWaiter *net_waiter_new(int size)
{
    NetWaiter *w = malloc(sizeof *w + (size_t)size * sizeof w->fds[0]);
    if (!w)
        return NULL;
    w->n = 0;
    w->slot_at = malloc((size_t)size * sizeof *w->slot_at);
    w->place_of = malloc((size_t)size * sizeof *w->place_of);
    if (!w->slot_at || !w->place_of) {
        net_waiter_free(w);
        return NULL;
    }
    return w;
}

void net_waiter_free(NetWaiter *w)
{
    if (!w)
        return;
    free(w->slot_at);
    free(w->place_of);
    free(w);
}

int net_waiter_add(NetWaiter *w, NetSocket s, int slot)
{
    w->fds[w->n] = (WSAPOLLFD){ .fd = s, .events = POLLOUT };
    w->slot_at[w->n] = slot;
    w->place_of[slot] = w->n++;
    return 0;
}

void net_waiter_remove(NetWaiter *w, NetSocket s, int slot)
{
    (void)s;
    int place = w->place_of[slot], last = --w->n;
    w->fds[place] = w->fds[last];
    w->slot_at[place] = w->slot_at[last];
    w->place_of[w->slot_at[place]] = place;
}

int net_waiter_wait(NetWaiter *w, int ms, int *slots, int max)
{
    int found = 0;
    if (w->n == 0) {
        Sleep((DWORD)ms);
        return 0;
    }
    int ready = WSAPoll(w->fds, (ULONG)w->n, ms);
    if (ready < 0)
        return -last_error();
    for (int i = 0; i < w->n && ready > 0 && found < max; i++)
        if (w->fds[i].revents)
            slots[found++] = w->slot_at[i];
    return found;
}
