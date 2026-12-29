/*
 * TCP connect() scan engine.
 *
 * One thread drives many non-blocking sockets through epoll, so the cost of a
 * scan does not grow with a thread per port. The engine has no GUI dependency.
 */
#ifndef SCANNER_H
#define SCANNER_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef enum {
    PORT_OPEN,     /* the handshake completed */
    PORT_CLOSED,   /* the host refused the connection */
    PORT_FILTERED, /* no usable answer: timed out, or reported unreachable */
    PORT_FAILED,   /* this machine could not run the probe */
} PortState;

typedef struct {
    struct sockaddr_storage addr; /* the port in here is ignored */
    socklen_t addr_len;
} ScanTarget;

typedef struct {
    ScanTarget target;
    uint16_t first_port;
    uint16_t last_port;
    int timeout_ms;   /* how long one port may take to answer */
    int max_inflight; /* sockets open at once; lowered to fit the fd limit */
} ScanConfig;

typedef struct {
    unsigned open, closed, filtered, failed;
    double seconds;
} ScanSummary;

/* Called once per port, on the thread that called scan_run(). */
typedef void (*ScanResultFn)(uint16_t port, PortState state, double latency_ms,
                             void *user);

#define SCAN_DEFAULT_TIMEOUT_MS 1500
#define SCAN_DEFAULT_INFLIGHT 512

/* Resolves an IPv4/IPv6 address or a hostname. Returns 0 or a getaddrinfo()
 * error code for gai_strerror(). May block on DNS. */
int scan_resolve(const char *host, ScanTarget *out);

/* Writes the numeric address of a target into buf. */
void scan_target_to_string(const ScanTarget *target, char *buf, size_t len);

/* Scans every port in the range and blocks until done. Setting *cancel from
 * another thread stops it early; cancel may be NULL.
 * Returns 0 (also when cancelled) or a negative errno. */
int scan_run(const ScanConfig *config, ScanResultFn on_result, void *user,
             const atomic_bool *cancel, ScanSummary *summary);

/* Name registered for a TCP port, or "" if there is none. */
void scan_service_name(uint16_t port, char *buf, size_t len);

#endif
