/* Engine tests. They only touch 127.0.0.1 and ::1. */
#include "../src/scanner.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static int failures;
#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            failures++;                                                      \
        }                                                                    \
    } while (0)

typedef struct {
    int seen[65536];
    PortState state[65536];
    int stop_after, total;
    atomic_bool cancel;
} Record;

static Record rec;

static void record(uint16_t port, PortState state, double latency_ms, void *user)
{
    Record *r = user;
    (void)latency_ms;
    r->seen[port]++;
    r->state[port] = state;
    if (++r->total == r->stop_after)
        atomic_store(&r->cancel, true);
}

static ScanConfig config_for(const char *host, int first, int last)
{
    ScanConfig c = { .first_port = first, .last_port = last,
                     .timeout_ms = 1000, .max_inflight = SCAN_DEFAULT_INFLIGHT };
    CHECK(scan_resolve(host, &c.target) == 0);
    memset(&rec, 0, sizeof rec);
    return c;
}

static int listen_on(int family, int backlog, uint16_t *port)
{
    struct sockaddr_storage ss = { .ss_family = family };
    socklen_t len = family == AF_INET ? sizeof(struct sockaddr_in)
                                      : sizeof(struct sockaddr_in6);
    if (family == AF_INET)
        ((struct sockaddr_in *)&ss)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else
        ((struct sockaddr_in6 *)&ss)->sin6_addr = in6addr_loopback;
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&ss, len) != 0 ||
        listen(fd, backlog) != 0) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    getsockname(fd, (struct sockaddr *)&ss, &len);
    *port = ntohs(((struct sockaddr_in *)&ss)->sin_port); /* same offset in v6 */
    return fd;
}

static void test_open_and_closed(void)
{
    uint16_t open_port, closed_port;
    int a = listen_on(AF_INET, 16, &open_port);
    int b = listen_on(AF_INET, 16, &closed_port);
    close(b);
    ScanConfig c = config_for("127.0.0.1", open_port, open_port);
    CHECK(scan_run(&c, record, &rec, NULL, NULL) == 0);
    CHECK(rec.state[open_port] == PORT_OPEN);
    c = config_for("127.0.0.1", closed_port, closed_port);
    CHECK(scan_run(&c, record, &rec, NULL, NULL) == 0);
    CHECK(rec.seen[closed_port] == 1 && rec.state[closed_port] == PORT_CLOSED);
    close(a);
}

/* Every port reported exactly once, with no closed port reported as open
 * because the scanner connected to itself. */
static void check_full_range(void)
{
    uint16_t port;
    int fd = listen_on(AF_INET, 16, &port);
    ScanSummary sum;
    ScanConfig c = config_for("127.0.0.1", 1, 65535);
    CHECK(scan_run(&c, record, &rec, NULL, &sum) == 0);
    int wrong = 0, false_open = 0;
    for (int p = 1; p <= 65535; p++) {
        wrong += rec.seen[p] != 1;
        if (rec.state[p] == PORT_OPEN && p != port) {
            /* Something else may really listen here: only a bindable port is
             * proof of a false result. */
            struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(p),
                                      .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
            int s = socket(AF_INET, SOCK_STREAM, 0);
            false_open += bind(s, (struct sockaddr *)&sa, sizeof sa) == 0;
            close(s);
        }
    }
    CHECK(wrong == 0);
    CHECK(false_open == 0);
    CHECK(rec.state[port] == PORT_OPEN);
    CHECK(sum.failed == 0);
    CHECK(sum.open + sum.closed + sum.filtered == 65535);
    printf("  65535 ports in %.2f s\n", sum.seconds);
    close(fd);
}

static void test_full_range(void)
{
    for (int i = 0; i < 3; i++)
        check_full_range();
}

static void test_low_fd_limit(void)
{
    struct rlimit old, low;
    getrlimit(RLIMIT_NOFILE, &old);
    low = old;
    low.rlim_cur = 32;
    CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0);
    check_full_range();
    /* Descriptors run out in the middle of a scan. */
    low.rlim_cur = 128;
    setrlimit(RLIMIT_NOFILE, &low);
    int hog[110], n = 0;
    while (n < 110 && (hog[n] = open("/dev/null", O_RDONLY)) >= 0)
        n++;
    check_full_range();
    while (n > 0)
        close(hog[--n]);
    setrlimit(RLIMIT_NOFILE, &old);
}

/* A listener with a full accept queue drops new SYNs, like a firewall. */
static void test_filtered_times_out(void)
{
    uint16_t port;
    int fd = listen_on(AF_INET, 0, &port);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port),
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int fill[4];
    for (int i = 0; i < 4; i++) {
        fill[i] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        connect(fill[i], (struct sockaddr *)&sa, sizeof sa);
    }
    usleep(50000);
    ScanSummary sum;
    ScanConfig c = config_for("127.0.0.1", port, port);
    c.timeout_ms = 300;
    CHECK(scan_run(&c, record, &rec, NULL, &sum) == 0);
    CHECK(rec.state[port] == PORT_FILTERED);
    CHECK(sum.seconds >= 0.29 && sum.seconds < 1.0);
    for (int i = 0; i < 4; i++)
        close(fill[i]);
    close(fd);
}

static void test_cancel(void)
{
    ScanConfig c = config_for("127.0.0.1", 1, 65535);
    rec.stop_after = 1000;
    CHECK(scan_run(&c, record, &rec, &rec.cancel, NULL) == 0);
    CHECK(rec.total >= 1000 && rec.total < 3000);
}

static void test_ipv6(void)
{
    uint16_t port;
    int fd = listen_on(AF_INET6, 16, &port);
    if (fd < 0) {
        printf("  skipped: no IPv6 here\n");
        return;
    }
    ScanConfig c = config_for("::1", port, port);
    CHECK(scan_run(&c, record, &rec, NULL, NULL) == 0);
    CHECK(rec.state[port] == PORT_OPEN);
    close(fd);
}

static void test_bad_input(void)
{
    ScanTarget t;
    CHECK(scan_resolve("999.1.1.1", &t) != 0);
    CHECK(scan_resolve("not a host", &t) != 0);
    ScanConfig c = config_for("127.0.0.1", 10, 5);
    CHECK(scan_run(&c, record, &rec, NULL, NULL) == -EINVAL);
    c = config_for("127.0.0.1", 0, 5);
    CHECK(scan_run(&c, record, &rec, NULL, NULL) == -EINVAL);
    CHECK(rec.total == 0);
}

int main(void)
{
    struct { const char *name; void (*run)(void); } tests[] = {
        { "open and closed ports", test_open_and_closed },
        { "full range, one result per port", test_full_range },
        { "low file descriptor limit", test_low_fd_limit },
        { "silent port times out as filtered", test_filtered_times_out },
        { "cancel stops early", test_cancel },
        { "IPv6", test_ipv6 },
        { "bad input is rejected", test_bad_input },
    };
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        int before = failures;
        printf("%s\n", tests[i].name);
        tests[i].run();
        printf("  %s\n", failures == before ? "ok" : "FAILED");
    }
    return failures != 0;
}
