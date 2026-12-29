#include "net.h"

#include <errno.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

/* Descriptors left for the rest of the process (GUI, DNS, files). */
#define RESERVED_FDS 64
#define EVENT_BATCH 256

void net_init(void) {}

double net_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

void net_sleep_ms(int ms)
{
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = ms % 1000 * 1000000L };
    nanosleep(&ts, NULL);
}

int net_connect(const struct sockaddr *to, socklen_t len, NetSocket *out)
{
    int fd = *out = socket(to->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return errno;
    struct linger reset = { .l_onoff = 1, .l_linger = 0 };
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
    return connect(fd, to, len) == 0 ? 0 : errno;
}

int net_connect_error(NetSocket s)
{
    int error = 0;
    socklen_t len = sizeof error;
    return getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &len) == 0 ? error : errno;
}

void net_close(NetSocket s)
{
    close(s);
}

int net_socket_limit(int wanted)
{
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur == RLIM_INFINITY)
        return wanted;
    long room = (long)rl.rlim_cur - RESERVED_FDS;
    if (room >= wanted)
        return wanted;
    return room > 0 ? (int)room : 1;
}

NetSocket net_udp(void)
{
    return socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
}

struct NetWaiter {
    int epoll_fd;
};

NetWaiter *net_waiter_new(int size)
{
    (void)size;
    NetWaiter *w = malloc(sizeof *w);
    if (!w)
        return NULL;
    w->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (w->epoll_fd < 0) {
        free(w);
        return NULL;
    }
    return w;
}

void net_waiter_free(NetWaiter *w)
{
    if (!w)
        return;
    close(w->epoll_fd);
    free(w);
}

int net_waiter_add(NetWaiter *w, NetSocket s, int slot)
{
    struct epoll_event ev = { .events = EPOLLOUT, .data.u32 = (uint32_t)slot };
    return epoll_ctl(w->epoll_fd, EPOLL_CTL_ADD, s, &ev) == 0 ? 0 : errno;
}

void net_waiter_remove(NetWaiter *w, NetSocket s, int slot)
{
    (void)w, (void)s, (void)slot; /* closing the socket does it */
}

int net_waiter_wait(NetWaiter *w, int ms, int *slots, int max)
{
    struct epoll_event events[EVENT_BATCH];
    int n = epoll_wait(w->epoll_fd, events, max < EVENT_BATCH ? max : EVENT_BATCH, ms);
    if (n < 0)
        return errno == EINTR ? 0 : -errno;
    for (int i = 0; i < n; i++)
        slots[i] = (int)events[i].data.u32;
    return n;
}
