#include "scanner.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Longest wait before noticing a cancel request. */
#define CANCEL_POLL_MS 50
#define EVENT_BATCH 256
/* New probes between polls. Small, so measured latency stays honest. */
#define START_BATCH 32

typedef struct {
    NetSocket socket; /* NET_NO_SOCKET when the slot is free */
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
    NetWaiter *waiter;
    double try_ms;     /* how long one attempt may take */
    uint16_t *retries; /* ports to try again, or NULL if once is enough */
    int n_retries, next_retry;
    Probe *probes;
    int free_head, oldest, newest;
    int inflight, limit;
} Scan;

typedef enum { PROBE_DONE, PROBE_NO_RESOURCES, PROBE_NO_ROUTE } ProbeStart;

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

static PortState classify(NetSocket s, int err)
{
    if (err == 0 && net_is_self_connection(s))
        return PORT_CLOSED;
    return state_from_errno(err);
}

static void probe_link(Scan *scan, NetSocket s, uint16_t port, double started)
{
    int i = scan->free_head;
    Probe *p = &scan->probes[i];

    scan->free_head = p->next;
    *p = (Probe){ .socket = s, .port = port, .started_ms = started,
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

    net_waiter_remove(scan->waiter, p->socket, i);
    net_close(p->socket);
    if (p->prev >= 0)
        scan->probes[p->prev].next = p->next;
    else
        scan->oldest = p->next;
    if (p->next >= 0)
        scan->probes[p->next].prev = p->prev;
    else
        scan->newest = p->prev;
    p->socket = NET_NO_SOCKET;
    p->next = scan->free_head;
    scan->free_head = i;
    scan->inflight--;
}

static ProbeStart probe_start(Scan *scan, uint16_t port)
{
    struct sockaddr_storage addr = scan->config->target.addr;
    if (addr.ss_family == AF_INET)
        ((struct sockaddr_in *)&addr)->sin_port = htons(port);
    else
        ((struct sockaddr_in6 *)&addr)->sin6_port = htons(port);

    NetSocket s;
    double started = net_now_ms();
    int err = net_connect((struct sockaddr *)&addr, scan->config->target.addr_len, &s);
    if (err == EINPROGRESS) {
        err = net_waiter_add(scan->waiter, s, scan->free_head);
        if (err == 0) {
            probe_link(scan, s, port, started);
            return PROBE_DONE;
        }
    }
    ProbeStart result = PROBE_DONE;
    if (net_is_shortage(err))
        result = PROBE_NO_RESOURCES;
    else if (err == ENETUNREACH) /* our own routing table says so: true for every port */
        result = PROBE_NO_ROUTE;
    else
        report(scan, port, s == NET_NO_SOCKET ? PORT_FAILED : classify(s, err),
               net_now_ms() - started);
    if (s != NET_NO_SOCKET)
        net_close(s);
    return result;
}

static void finish_ready(Scan *scan, const int *slots, int count)
{
    for (int n = 0; n < count; n++) {
        Probe *p = &scan->probes[slots[n]];
        report(scan, p->port, classify(p->socket, net_connect_error(p->socket)),
               net_now_ms() - p->started_ms);
        probe_release(scan, slots[n]);
    }
}

static void expire_old(Scan *scan)
{
    double deadline = net_now_ms() - scan->try_ms;

    while (scan->oldest >= 0 && scan->probes[scan->oldest].started_ms <= deadline) {
        int i = scan->oldest;
        if (scan->retries && scan->next_retry == 0)
            scan->retries[scan->n_retries++] = scan->probes[i].port;
        else
            report(scan, scan->probes[i].port, PORT_FILTERED, 0);
        probe_release(scan, i);
    }
}

static int wait_ms(const Scan *scan)
{
    double left = scan->probes[scan->oldest].started_ms +
                  scan->try_ms - net_now_ms();
    if (left <= 0)
        return 0;
    return left < CANCEL_POLL_MS ? (int)left + 1 : CANCEL_POLL_MS;
}

/* The next port to start, or -1. First the whole range, then the ports that did
 * not answer. */
static int next_port(const Scan *scan, int next)
{
    if (next <= scan->config->last_port)
        return next;
    bool second_round = scan->next_retry > 0 || scan->inflight == 0;
    return second_round && scan->next_retry < scan->n_retries ? scan->retries[scan->next_retry] : -1;
}

static int scan_loop(Scan *scan, const atomic_bool *cancel)
{
    int ended[EVENT_BATCH];
    int next = scan->config->first_port, port = next;

    while (port >= 0 || scan->inflight > 0) {
        /* Poll between small batches, so answers that are already in are
         * handled promptly. */
        for (int n = 0; n < START_BATCH && port >= 0 && scan->inflight < scan->limit; n++) {
            if (cancel && atomic_load(cancel))
                return 0;
            ProbeStart started = probe_start(scan, (uint16_t)port);
            if (started == PROBE_NO_ROUTE)
                return -ENETUNREACH;
            if (started == PROBE_NO_RESOURCES) {
                if (scan->inflight > 0) {
                    /* Go on with what we have and retry this port later. */
                    scan->limit = scan->inflight;
                    break;
                }
                report(scan, (uint16_t)port, PORT_FAILED, 0);
            }
            if (next <= scan->config->last_port)
                next++;
            else
                scan->next_retry++;
            port = next_port(scan, next);
        }
        if (cancel && atomic_load(cancel))
            return 0;
        if (scan->inflight > 0) {
            bool can_start = port >= 0 && scan->inflight < scan->limit;
            int ready = net_waiter_wait(scan->waiter, can_start ? 0 : wait_ms(scan), ended,
                                        EVENT_BATCH);
            if (ready < 0)
                return ready;
            finish_ready(scan, ended, ready);
            expire_old(scan);
        }
        port = next_port(scan, next);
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
    double started = net_now_ms();
    int rc;

    net_init();
    const int ports = config->last_port - config->first_port + 1;
    scan.limit = net_socket_limit(config->max_inflight > 0 ? config->max_inflight
                                                           : SCAN_DEFAULT_INFLIGHT);
    if (scan.limit > ports)
        scan.limit = ports;
    const int slots = scan.limit;
    scan.try_ms = (double)config->timeout_ms / NET_CONNECT_TRIES;
    scan.probes = malloc(slots * sizeof *scan.probes);
    scan.waiter = net_waiter_new(slots);
    if (NET_CONNECT_TRIES > 1)
        scan.retries = malloc(ports * sizeof *scan.retries);
    if (scan.probes && scan.waiter && (scan.retries || NET_CONNECT_TRIES == 1)) {
        for (int i = 0; i < slots; i++)
            scan.probes[i] = (Probe){ .socket = NET_NO_SOCKET,
                                      .next = i + 1 < slots ? i + 1 : -1 };
        rc = scan_loop(&scan, cancel);
        while (scan.oldest >= 0)
            probe_release(&scan, scan.oldest);
    } else {
        rc = -ENOMEM;
    }
    net_waiter_free(scan.waiter);
    free(scan.retries);
    free(scan.probes);

    scan.summary.seconds = (net_now_ms() - started) / 1000.0;
    if (summary)
        *summary = scan.summary;
    return rc;
}

int scan_resolve(const char *host, ScanTarget *out)
{
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM,
                              .ai_flags = AI_ADDRCONFIG };
    struct addrinfo *found;

    net_init();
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
    struct servent *found = NULL;

#ifdef _WIN32
    net_init();
    found = getservbyport(htons(port), "tcp"); /* a copy for each thread */
    if (found)
#else
    struct servent entry;
    char storage[1024];
    if (getservbyport_r(htons(port), "tcp", &entry, storage, sizeof storage,
                        &found) == 0 && found)
#endif
        snprintf(buf, len, "%s", found->s_name);
    else if (len > 0)
        buf[0] = '\0';
}
