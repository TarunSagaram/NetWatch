#include "discover.h"

#include "names.h"
#include "router.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_INFLIGHT 256
#define CONNECT_MS 1200
#define CANCEL_POLL_MS 50
#define QUIET_MS 9000 /* how long Linux takes to give up on a device it once knew */
#define NAMES_MS 1500 /* for each of two rounds */
#define MAX_LANS 16

/* What tells devices apart at home: remote control, web pages, file sharing,
 * printers, cameras, televisions and phones. */
const uint16_t discover_ports[DEVICE_PORTS] = { 21, 22, 23, 53, 80, 139, 443, 445, 554, 631, 3389,
                                                5000, 5900, 8009, 8080, 8443, 9100, 32400, 62078 };

/* Behind another router, only an answer on one of these shows that a device is
 * there. The likeliest first. */
static const uint16_t far_ports[] = { 80, 443, 22, 445, 53, 62078, 8080, 9100 };
static const uint16_t near_ports[] = { 80 };

typedef struct {
    const AddressRange *range;
    const DiscoverEvents *events;
    const atomic_bool *cancel;
    LanInterface lans[MAX_LANS];
    size_t n_lans;
    uint32_t router; /* 0 if there is none */
    Device *devices;
    size_t n_devices;
} Run;

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static bool cancelled(const Run *run)
{
    return run->cancel && atomic_load(run->cancel);
}

static void set_stage(const Run *run, DiscoverStage stage)
{
    if (!cancelled(run))
        run->events->stage(stage, run->events->user);
}

static void report(const Run *run, const Device *device)
{
    run->events->device(device, run->events->user);
}

static struct sockaddr_in socket_address(uint32_t address, uint16_t port)
{
    return (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(port),
                                 .sin_addr.s_addr = htonl(address) };
}

/* The network that an address is directly on, or NULL. */
static const LanInterface *find_lan(const Run *run, uint32_t address)
{
    for (size_t i = 0; i < run->n_lans; i++)
        if (((run->lans[i].address ^ address) & run->lans[i].mask) == 0)
            return &run->lans[i];
    return NULL;
}

static Device *find_device(Run *run, uint32_t address)
{
    for (size_t i = 0; i < run->n_devices; i++)
        if (run->devices[i].address == address)
            return &run->devices[i];
    return NULL;
}

/* There is room for every address in the range. */
static Device *add_device(Run *run, uint32_t address)
{
    Device *device = find_device(run, address);
    if (device)
        return device;
    device = &run->devices[run->n_devices++];
    memset(device, 0, sizeof *device);
    device->address = address;
    device->is_router = address == run->router;
    for (size_t i = 0; i < run->n_lans; i++) {
        const LanInterface *lan = &run->lans[i];
        if (lan->address != address)
            continue;
        device->is_self = true;
        device->has_mac = lan->has_mac;
        memcpy(device->mac, lan->mac, sizeof device->mac);
    }
    report(run, device);
    return device;
}

/* ---- Connecting to many addresses at once ---- */

typedef enum { NO_ANSWER, REFUSED, ACCEPTED } Answer;
typedef void (*AnswerFn)(Run *run, uint32_t address, uint16_t port, Answer answer);

/* On this computer itself, TCP can connect a socket to itself. */
static bool is_self_connection(int fd)
{
    struct sockaddr_in local, peer;
    socklen_t local_len = sizeof local, peer_len = sizeof peer;
    return getsockname(fd, (struct sockaddr *)&local, &local_len) == 0 &&
           getpeername(fd, (struct sockaddr *)&peer, &peer_len) == 0 &&
           local.sin_port == peer.sin_port && local.sin_addr.s_addr == peer.sin_addr.s_addr;
}

static Answer answer_from(int fd, int error)
{
    if (error == 0)
        return is_self_connection(fd) ? REFUSED : ACCEPTED;
    return error == ECONNREFUSED || error == ECONNRESET ? REFUSED : NO_ANSWER;
}

static bool is_shortage(int error)
{
    return error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM ||
           error == EAGAIN || error == EADDRNOTAVAIL;
}

/* Tries every port on every address, one port at a time so that no device gets
 * them all at once. */
static int sweep(Run *run, const uint32_t *addresses, size_t n_addresses, const uint16_t *ports,
                 size_t n_ports, AnswerFn on_answer)
{
    struct pollfd fds[MAX_INFLIGHT];
    struct { uint32_t address; uint16_t port; double started; } tries[MAX_INFLIGHT];
    size_t next = 0, total = n_addresses * n_ports, limit = MAX_INFLIGHT;
    nfds_t inflight = 0;
    int rc = 0;

    while (!rc && !cancelled(run) && (next < total || inflight > 0)) {
        while (next < total && inflight < limit) {
            uint32_t address = addresses[next % n_addresses];
            uint16_t port = ports[next / n_addresses];
            struct sockaddr_in to = socket_address(address, port);
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            struct linger reset = { .l_onoff = 1, .l_linger = 0 };
            int error = 0;
            if (fd >= 0)
                setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
            if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0)
                error = errno;
            if (error == EINPROGRESS) {
                fds[inflight] = (struct pollfd){ .fd = fd, .events = POLLOUT };
                tries[inflight].address = address;
                tries[inflight].port = port;
                tries[inflight++].started = now_ms();
                next++;
                continue;
            }
            if (is_shortage(error) && inflight > 0) {
                if (fd >= 0)
                    close(fd);
                limit = inflight; /* go on with what we have, and retry this one */
                break;
            }
            if (error == ENETUNREACH)
                rc = -error;
            else if (fd >= 0)
                on_answer(run, address, port, answer_from(fd, error));
            if (fd >= 0)
                close(fd);
            next++;
            if (rc)
                break;
        }
        if (rc || inflight == 0)
            continue;
        if (poll(fds, inflight, CANCEL_POLL_MS) < 0 && errno != EINTR)
            rc = -errno;
        double deadline = now_ms() - CONNECT_MS;
        for (nfds_t i = inflight; !rc && i-- > 0;) {
            bool answered = fds[i].revents != 0;
            if (!answered && tries[i].started > deadline)
                continue;
            if (answered) {
                int error = 0;
                socklen_t len = sizeof error;
                if (getsockopt(fds[i].fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0)
                    error = errno;
                on_answer(run, tries[i].address, tries[i].port, answer_from(fds[i].fd, error));
            }
            close(fds[i].fd);
            inflight--;
            fds[i] = fds[inflight];
            tries[i] = tries[inflight];
        }
    }
    while (inflight > 0)
        close(fds[--inflight].fd);
    return rc;
}

static void note_port(Run *run, uint32_t address, uint16_t port, Answer answer)
{
    if (answer == NO_ANSWER)
        return;
    Device *device = add_device(run, address);
    unsigned at = 0;
    while (at < device->n_open && device->open[at] < port)
        at++;
    if (answer != ACCEPTED || device->n_open == DEVICE_PORTS ||
        (at < device->n_open && device->open[at] == port))
        return;
    memmove(&device->open[at + 1], &device->open[at],
            (device->n_open - at) * sizeof *device->open);
    device->open[at] = port;
    device->n_open++;
    report(run, device);
}

/* ---- Devices that ignore connections ---- */

/* An empty message makes Linux check that a device it remembers is still there. */
static void nudge(int fd, uint32_t address)
{
    struct sockaddr_in to = socket_address(address, 9);
    sendto(fd, "", 0, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof to);
}

/* Some routers and virtual networks answer for every address there is. */
static bool answers_for_everyone(const Neighbour *all, size_t n, const Neighbour *one)
{
    int same = 0;
    for (size_t i = 0; i < n; i++)
        same += all[i].state == NEIGHBOUR_PRESENT && all[i].has_mac &&
                memcmp(all[i].mac, one->mac, sizeof one->mac) == 0;
    return same > 3;
}

/* Waits until Linux has made up its mind about every neighbour. */
static void add_neighbours(Run *run)
{
    enum { MAX = 4 * LAN_MAX_ADDRESSES };
    Neighbour *all = malloc(MAX * sizeof *all);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    double deadline = now_ms() + QUIET_MS;
    size_t n = 0;

    while (all && !cancelled(run)) {
        bool waiting = false;
        size_t kept = 0;
        n = lan_neighbours(all, MAX);
        for (size_t i = 0; i < n; i++) {
            if (all[i].address < run->range->first || all[i].address > run->range->last)
                continue;
            waiting |= all[i].state == NEIGHBOUR_ASKING || all[i].state == NEIGHBOUR_OLD;
            if (all[i].state == NEIGHBOUR_OLD && fd >= 0)
                nudge(fd, all[i].address);
            all[kept++] = all[i];
        }
        n = kept;
        if (!waiting || now_ms() > deadline)
            break;
        poll(NULL, 0, 100);
    }
    for (size_t i = 0; i < n && !cancelled(run); i++) {
        Device *device = find_device(run, all[i].address);
        if (!all[i].has_mac)
            continue;
        if (!device) {
            if (all[i].state != NEIGHBOUR_PRESENT || answers_for_everyone(all, n, &all[i]))
                continue;
            device = add_device(run, all[i].address);
        }
        if (!device->is_self) {
            memcpy(device->mac, all[i].mac, sizeof device->mac);
            device->has_mac = true;
        }
    }
    if (fd >= 0)
        close(fd);
    free(all);
}

static void add_makers(Run *run)
{
    MakerQuery *queries = calloc(run->n_devices + 1, sizeof *queries);
    size_t n = 0;
    if (!queries)
        return;
    for (size_t i = 0; i < run->n_devices; i++)
        if (run->devices[i].has_mac && !lan_mac_is_random(run->devices[i].mac))
            memcpy(queries[n++].mac, run->devices[i].mac, 6);
    lan_find_makers(queries, n);
    n = 0;
    for (size_t i = 0; i < run->n_devices; i++) {
        Device *device = &run->devices[i];
        if (!device->has_mac)
            continue;
        if (!lan_mac_is_random(device->mac))
            memcpy(device->maker, queries[n++].maker, sizeof device->maker);
        report(run, device);
    }
    free(queries);
}

/* ---- Names ---- */

static uint32_t name_server(void)
{
    char line[256], text[LAN_ADDRESS_LEN];
    struct in_addr in;
    uint32_t found = 0;
    FILE *file = fopen("/etc/resolv.conf", "r");
    while (file && !found && fgets(line, sizeof line, file))
        if (sscanf(line, "nameserver %15s", text) == 1 && inet_pton(AF_INET, text, &in) == 1)
            found = ntohl(in.s_addr);
    if (file)
        fclose(file);
    return found;
}

static void ask_reverse(int fd, uint32_t about, uint32_t to_address, uint16_t to_port)
{
    uint8_t packet[NAMES_PACKET];
    struct sockaddr_in to = socket_address(to_address, to_port);
    size_t len = names_ask_reverse(packet, (uint16_t)about, about);
    sendto(fd, packet, len, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof to);
}

static void ask_names(const Run *run, int fd, uint32_t server)
{
    for (size_t i = 0; i < run->n_devices; i++) {
        const Device *device = &run->devices[i];
        if (device->name[0] || device->is_self)
            continue;
        if (server)
            ask_reverse(fd, device->address, server, 53);
        if (run->router && run->router != server)
            ask_reverse(fd, device->address, run->router, 53);

        const LanInterface *lan = find_lan(run, device->address);
        if (lan) { /* mDNS: everyone hears the question, its subject answers */
            struct in_addr out = { .s_addr = htonl(lan->address) };
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &out, sizeof out);
            ask_reverse(fd, device->address, 0xE00000FB, 5353); /* 224.0.0.251 */
        }
        uint8_t packet[NAMES_PACKET];
        struct sockaddr_in to = socket_address(device->address, 137);
        size_t len = names_ask_netbios(packet, (uint16_t)device->address);
        sendto(fd, packet, len, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof to);
    }
}

static void read_name_answer(Run *run, int fd, uint32_t server)
{
    uint8_t data[1500];
    char name[64];
    uint32_t about;
    struct sockaddr_in from;
    socklen_t from_len = sizeof from;
    ssize_t len = recvfrom(fd, data, sizeof data, MSG_DONTWAIT, (struct sockaddr *)&from,
                           &from_len);
    if (len <= 0)
        return;
    uint32_t sender = ntohl(from.sin_addr.s_addr);
    unsigned port = ntohs(from.sin_port);
    if (port == 137) {
        if (!names_read_netbios(data, (size_t)len, name, sizeof name))
            return;
        about = sender;
    } else {
        if (!names_read_reverse(data, (size_t)len, &about, name, sizeof name))
            return;
        /* Only a name server may speak for another device. */
        bool trusted = port == 53 && (sender == server || sender == run->router);
        if (!trusted && !(port == 5353 && sender == about))
            return;
    }
    Device *device = find_device(run, about);
    if (!device || device->name[0])
        return;
    snprintf(device->name, sizeof device->name, "%s", name);
    report(run, device);
}

static void add_names(Run *run)
{
    uint32_t server = name_server();
    size_t unnamed = 0;
    int fd;

    for (size_t i = 0; i < run->n_devices; i++) {
        Device *device = &run->devices[i];
        if (device->is_self && gethostname(device->name, sizeof device->name) == 0) {
            device->name[sizeof device->name - 1] = '\0';
            report(run, device);
        }
        unnamed += !device->name[0];
    }
    if (unnamed == 0 || (fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) < 0)
        return;
    for (int round = 0; round < 2; round++) {
        ask_names(run, fd, server);
        double deadline = now_ms() + NAMES_MS;
        while (!cancelled(run) && now_ms() < deadline) {
            struct pollfd wait = { .fd = fd, .events = POLLIN };
            if (poll(&wait, 1, CANCEL_POLL_MS) > 0)
                read_name_answer(run, fd, server);
        }
    }
    close(fd);
}

/* ---- The whole search ---- */

int discover_run(const AddressRange *range, const DiscoverEvents *events,
                 const atomic_bool *cancel)
{
    size_t size = (size_t)range->last - range->first + 1, n_near = 0, n_far = 0;
    if (range->last < range->first || size > LAN_MAX_ADDRESSES)
        return -EINVAL;

    Run run = { .range = range, .events = events, .cancel = cancel };
    Router router;
    struct in_addr in;
    if (router_find(&router) && inet_pton(AF_INET, router.address, &in) == 1)
        run.router = ntohl(in.s_addr);
    run.n_lans = lan_interfaces(run.lans, MAX_LANS);

    /* Near ones from the front, far ones from the back. */
    uint32_t *addresses = malloc(size * sizeof *addresses);
    run.devices = malloc(size * sizeof *run.devices);
    int rc = addresses && run.devices ? 0 : -ENOMEM;
    for (size_t i = 0; !rc && i < size; i++) {
        uint32_t address = range->first + (uint32_t)i;
        if (find_lan(&run, address))
            addresses[n_near++] = address;
        else
            addresses[size - ++n_far] = address;
    }

    if (!rc) {
        set_stage(&run, STAGE_LOOKING);
        for (size_t i = 0; i < run.n_lans; i++)
            if (run.lans[i].address >= range->first && run.lans[i].address <= range->last)
                add_device(&run, run.lans[i].address);
        rc = sweep(&run, addresses, n_near, near_ports, 1, note_port);
    }
    if (!rc)
        rc = sweep(&run, addresses + n_near, n_far, far_ports,
                   sizeof far_ports / sizeof *far_ports, note_port);
    if (!rc && n_near > 0) {
        set_stage(&run, STAGE_WAITING);
        add_neighbours(&run);
        add_makers(&run);
    }
    if (!rc && run.n_devices > 0) {
        set_stage(&run, STAGE_NAMES);
        add_names(&run);
        set_stage(&run, STAGE_PORTS);
        size_t n = run.n_devices;
        for (size_t i = 0; i < n; i++)
            addresses[i] = run.devices[i].address;
        rc = sweep(&run, addresses, n, discover_ports, DEVICE_PORTS, note_port);
    }
    free(addresses);
    free(run.devices);
    return rc;
}

static bool has_port(const Device *device, uint16_t port)
{
    for (unsigned i = 0; i < device->n_open; i++)
        if (device->open[i] == port)
            return true;
    return false;
}

DeviceKind device_kind(const Device *device)
{
    if (device->is_self)
        return KIND_SELF;
    if (device->is_router)
        return KIND_ROUTER;
    if (has_port(device, 9100) || has_port(device, 631))
        return KIND_PRINTER;
    if (has_port(device, 554))
        return KIND_CAMERA;
    if (has_port(device, 8009))
        return KIND_TV;
    if (has_port(device, 62078) ||
        (device->has_mac && lan_mac_is_random(device->mac) && device->n_open == 0))
        return KIND_PHONE;
    if (has_port(device, 445) || has_port(device, 139) || has_port(device, 3389) ||
        has_port(device, 22) || has_port(device, 5900))
        return KIND_COMPUTER;
    return KIND_UNKNOWN;
}
