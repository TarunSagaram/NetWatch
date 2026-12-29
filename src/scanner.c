#include "scanner.h"

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

/* Descriptors left for the rest of the process (GUI, DNS, files). */
#define RESERVED_FDS 64
/* Longest wait before noticing a cancel request. */
#define CANCEL_POLL_MS 50
#define EVENT_BATCH 256
/* New probes between polls. Small, so measured latency stays honest. */
#define START_BATCH 32

typedef struct {
    int fd; /* -1 when the slot is free */
    uint16_t port;
    double started_ms;
    /* Active probes form a list ordered by start time. All share one timeout,
     * so the head is always the next to expire. Free slots reuse `next`. */
    int prev, next;
} Probe;

typedef struct {
    const ScanConfig *config;
    ScanResultFn on_result;
    void *user;
    ScanSummary summary;
    int epoll_fd;
    Probe *probes;
    int free_head, oldest, newest;
    int inflight, limit;
} Scan;

typedef enum { PROBE_DONE, PROBE_NO_RESOURCES, PROBE_NO_ROUTE } ProbeStart;

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static void report(Scan *scan, uint16_t port, PortState state, double latency_ms)
{
    switch (state) {
    case PORT_OPEN: scan->summary.open++; break;
    case PORT_CLOSED: scan->summary.closed++; break;
    case PORT_FILTERED: scan->summary.filtered++; break;
    case PORT_FAILED: scan->summary.failed++; break;
    }
    if (scan->on_result)
        scan->on_result(port, state, latency_ms, scan->user);
}

static PortState state_from_errno(int err)
{
    switch (err) {
    case 0: return PORT_OPEN;
    case ECONNREFUSED:
    case ECONNRESET: return PORT_CLOSED;
    case ETIMEDOUT:
    case EHOSTUNREACH:
    case ENETUNREACH:
    case EACCES: /* ICMP "administratively prohibited" */
    case EPERM: return PORT_FILTERED;
    default: return PORT_FAILED;
    }
}

/* When scanning localhost, the kernel can pick the scanned port as our own
 * source port. TCP then connects the socket to itself and a closed port looks
 * open. Both ends having the same address gives it away. */
static bool is_self_connection(int fd)
{
    struct sockaddr_storage local, peer;
    socklen_t local_len = sizeof local, peer_len = sizeof peer;

    if (getsockname(fd, (struct sockaddr *)&local, &local_len) != 0 ||
        getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0 ||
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

static PortState classify(int fd, int err)
{
    if (err == 0 && is_self_connection(fd))
        return PORT_CLOSED;
    return state_from_errno(err);
}

static void probe_link(Scan *scan, int fd, uint16_t port, double started)
{
    int i = scan->free_head;
    Probe *p = &scan->probes[i];

    scan->free_head = p->next;
    *p = (Probe){ .fd = fd, .port = port, .started_ms = started,
                  .prev = scan->newest, .next = -1 };
    if (scan->newest >= 0)
        scan->probes[scan->newest].next = i;
    else
        scan->oldest = i;
    scan->newest = i;
    scan->inflight++;
}

static void probe_release(Scan *scan, int i)
{
    Probe *p = &scan->probes[i];

    close(p->fd); /* also removes it from epoll */
    if (p->prev >= 0)
        scan->probes[p->prev].next = p->next;
    else
        scan->oldest = p->next;
    if (p->next >= 0)
        scan->probes[p->next].prev = p->prev;
    else
        scan->newest = p->prev;
    p->fd = -1;
    p->next = scan->free_head;
    scan->free_head = i;
    scan->inflight--;
}

static bool is_resource_error(int err)
{
    return err == EMFILE || err == ENFILE || err == ENOBUFS || err == ENOMEM ||
           err == EADDRNOTAVAIL || err == EAGAIN;
}

static ProbeStart probe_start(Scan *scan, uint16_t port)
{
    struct sockaddr_storage addr = scan->config->target.addr;
    if (addr.ss_family == AF_INET)
        ((struct sockaddr_in *)&addr)->sin_port = htons(port);
    else
        ((struct sockaddr_in6 *)&addr)->sin6_port = htons(port);

    int fd = socket(addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (is_resource_error(errno))
            return PROBE_NO_RESOURCES;
        report(scan, port, PORT_FAILED, 0);
        return PROBE_DONE;
    }

    /* Close with a reset, so a large scan does not leave thousands of our own
     * ports in TIME_WAIT. */
    struct linger reset = { .l_onoff = 1, .l_linger = 0 };
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);

    double started = now_ms();
    int err = connect(fd, (struct sockaddr *)&addr, scan->config->target.addr_len) == 0
                  ? 0 : errno;

    if (err == EINPROGRESS) {
        struct epoll_event ev = { .events = EPOLLOUT, .data.u32 = scan->free_head };
        if (epoll_ctl(scan->epoll_fd, EPOLL_CTL_ADD, fd, &ev) == 0) {
            probe_link(scan, fd, port, started);
            return PROBE_DONE;
        }
        err = errno;
    }
    if (is_resource_error(err)) {
        close(fd);
        return PROBE_NO_RESOURCES;
    }
    /* Refused by our own routing table, so every port would fail the same. */
    if (err == ENETUNREACH) {
        close(fd);
        return PROBE_NO_ROUTE;
    }
    report(scan, port, classify(fd, err), now_ms() - started);
    close(fd);
    return PROBE_DONE;
}

static void finish_ready(Scan *scan, const struct epoll_event *events, int count)
{
    for (int n = 0; n < count; n++) {
        int i = events[n].data.u32;
        Probe *p = &scan->probes[i];
        int err = 0;
        socklen_t len = sizeof err;

        if (getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0)
            err = errno;
        report(scan, p->port, classify(p->fd, err), now_ms() - p->started_ms);
        probe_release(scan, i);
    }
}

static void expire_old(Scan *scan)
{
    double deadline = now_ms() - scan->config->timeout_ms;

    while (scan->oldest >= 0 && scan->probes[scan->oldest].started_ms <= deadline) {
        int i = scan->oldest;
        report(scan, scan->probes[i].port, PORT_FILTERED, 0);
        probe_release(scan, i);
    }
}

static int wait_ms(const Scan *scan)
{
    double left = scan->probes[scan->oldest].started_ms +
                  scan->config->timeout_ms - now_ms();
    if (left <= 0)
        return 0;
    return left < CANCEL_POLL_MS ? (int)left + 1 : CANCEL_POLL_MS;
}

static int inflight_limit(int wanted, int ports)
{
    struct rlimit rl;
    int limit = wanted > 0 ? wanted : SCAN_DEFAULT_INFLIGHT;

    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        long room = (long)rl.rlim_cur - RESERVED_FDS;
        if (room < limit)
            limit = room > 0 ? (int)room : 1;
    }
    return limit < ports ? limit : ports;
}

static int scan_loop(Scan *scan, const atomic_bool *cancel)
{
    struct epoll_event events[EVENT_BATCH];
    int next = scan->config->first_port;
    const int last = scan->config->last_port;

    while (next <= last || scan->inflight > 0) {
        /* Poll between small batches, so answers that are already in are
         * handled promptly. */
        for (int n = 0; n < START_BATCH && next <= last &&
                        scan->inflight < scan->limit; n++) {
            if (cancel && atomic_load(cancel))
                return 0;
            ProbeStart started = probe_start(scan, next);
            if (started == PROBE_NO_ROUTE)
                return -ENETUNREACH;
            if (started == PROBE_NO_RESOURCES) {
                if (scan->inflight > 0) {
                    /* Go on with what we have and retry this port later. */
                    scan->limit = scan->inflight;
                    break;
                }
                report(scan, next, PORT_FAILED, 0);
            }
            next++;
        }
        if (cancel && atomic_load(cancel))
            return 0;
        if (scan->inflight == 0)
            continue;

        bool can_start = next <= last && scan->inflight < scan->limit;
        int ready = epoll_wait(scan->epoll_fd, events, EVENT_BATCH,
                               can_start ? 0 : wait_ms(scan));
        if (ready < 0 && errno != EINTR)
            return -errno;
        if (ready > 0)
            finish_ready(scan, events, ready);
        expire_old(scan);
    }
    return 0;
}

int scan_run(const ScanConfig *config, ScanResultFn on_result, void *user,
             const atomic_bool *cancel, ScanSummary *summary)
{
    int family = config->target.addr.ss_family;
    if (config->first_port == 0 || config->first_port > config->last_port ||
        config->timeout_ms <= 0 || (family != AF_INET && family != AF_INET6))
        return -EINVAL;

    Scan scan = { .config = config, .on_result = on_result, .user = user,
                  .oldest = -1, .newest = -1 };
    double started = now_ms();
    int rc;

    scan.limit = inflight_limit(config->max_inflight,
                                config->last_port - config->first_port + 1);
    const int slots = scan.limit;
    scan.probes = malloc(slots * sizeof *scan.probes);
    if (!scan.probes)
        return -ENOMEM;
    for (int i = 0; i < slots; i++)
        scan.probes[i] = (Probe){ .fd = -1, .next = i + 1 < slots ? i + 1 : -1 };

    scan.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (scan.epoll_fd < 0) {
        rc = -errno;
    } else {
        rc = scan_loop(&scan, cancel);
        while (scan.oldest >= 0)
            probe_release(&scan, scan.oldest);
        close(scan.epoll_fd);
    }
    free(scan.probes);

    scan.summary.seconds = (now_ms() - started) / 1000.0;
    if (summary)
        *summary = scan.summary;
    return rc;
}

int scan_resolve(const char *host, ScanTarget *out)
{
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM,
                              .ai_flags = AI_ADDRCONFIG };
    struct addrinfo *found;

    int rc = getaddrinfo(host, NULL, &hints, &found);
    if (rc != 0)
        return rc;
    memset(out, 0, sizeof *out);
    memcpy(&out->addr, found->ai_addr, found->ai_addrlen);
    out->addr_len = found->ai_addrlen;
    freeaddrinfo(found);
    return 0;
}

void scan_target_to_string(const ScanTarget *target, char *buf, size_t len)
{
    if (getnameinfo((const struct sockaddr *)&target->addr, target->addr_len,
                    buf, len, NULL, 0, NI_NUMERICHOST) != 0)
        snprintf(buf, len, "?");
}

void scan_service_name(uint16_t port, char *buf, size_t len)
{
    struct servent entry, *found = NULL;
    char storage[1024];

    if (getservbyport_r(htons(port), "tcp", &entry, storage, sizeof storage,
                        &found) == 0 && found)
        snprintf(buf, len, "%s", found->s_name);
    else if (len > 0)
        buf[0] = '\0';
}
