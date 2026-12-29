/*
 * A pretend home network that exists only in this process: a virtual cable with
 * this computer on one end and, on the other, a program that plays a router, a
 * printer, a television and so on. Linux gives it no route to the real network,
 * so nothing can leave. Needs no administrator rights.
 *
 *   home_lab             listens to it, then searches it, and checks what was found
 *   home_lab ./netwatch  opens the app in there, while devices announce themselves
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../src/attack_watch.h"
#include "../src/capture.h"
#include "../src/device_watch.h"
#include "../src/discover.h"
#include "../src/names.h"
#include "../src/search_traffic.h"

_Static_assert(DEVICE_PORTS < SCAN_PORTS, "a map must not look like a port scan");

#define NET 0xC0A84D00u /* 192.168.77.0 */
#define SELF 10
#define ROUTER 1
#define GONE 90 /* Linux remembers it, but it has left */

typedef enum { NAMED_BY_ROUTER, NAMED_BY_MDNS, NAMED_BY_NETBIOS } Naming;

typedef struct {
    uint8_t host, mac[6];
    const char *name;
    Naming naming;
    bool ignores_tcp;
    uint16_t open[6];
    DeviceKind kind;
} Pretend;

/* The first halves of the hardware addresses belong to real makers. */
static const Pretend devices[] = {
    { 1, {0x50, 0xC7, 0xBF, 1, 1, 1}, "router", NAMED_BY_ROUTER, false, {53, 80, 443},
      KIND_ROUTER },
    { 20, {0x00, 0x14, 0x22, 2, 2, 2}, "OFFICE-PC", NAMED_BY_NETBIOS, false, {139, 445, 3389},
      KIND_COMPUTER },
    { 23, {0x3C, 0xD9, 0x2B, 3, 3, 3}, "office-printer", NAMED_BY_MDNS, false, {80, 631, 9100},
      KIND_PRINTER },
    { 31, {0x44, 0x19, 0xB6, 4, 4, 4}, "front-door-camera", NAMED_BY_ROUTER, false, {80, 554},
      KIND_CAMERA },
    { 40, {0x54, 0x60, 0x09, 5, 5, 5}, "living-room-tv", NAMED_BY_MDNS, false, {8009, 8443},
      KIND_TV },
    { 52, {0x9A, 0x11, 0x22, 6, 6, 6}, NULL, NAMED_BY_ROUTER, true, {0}, KIND_PHONE },
    { 60, {0xB8, 0x27, 0xEB, 7, 7, 7}, "raspberrypi", NAMED_BY_MDNS, false, {22, 80},
      KIND_COMPUTER },
    { 77, {0xF0, 0x25, 0xB7, 8, 8, 8}, NULL, NAMED_BY_ROUTER, true, {0}, KIND_UNKNOWN },
};
#define N_DEVICES (sizeof devices / sizeof *devices)

static int wire = -1; /* the other end of the cable */
static atomic_uint received; /* packets from this computer */

static void die(const char *what)
{
    perror(what);
    exit(2);
}

/* ---- Playing the devices ---- */

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p) << 16 | get16(p + 2); }
static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v & 0xFFFF); }

static const Pretend *find(uint32_t address)
{
    for (size_t i = 0; i < N_DEVICES; i++)
        if (address == (NET | devices[i].host))
            return &devices[i];
    return NULL;
}

static uint32_t sum(const uint8_t *data, size_t len, uint32_t start)
{
    for (size_t i = 0; i + 1 < len; i += 2)
        start += get16(data + i);
    return len % 2 ? start + (uint32_t)(data[len - 1] << 8) : start;
}

static uint16_t fold(uint32_t s)
{
    while (s >> 16)
        s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

/* Sends what follows the IP header back to whoever sent the frame. */
static void reply(const Pretend *from, const uint8_t *frame, unsigned protocol,
                  const uint8_t *body, size_t len)
{
    uint8_t out[600] = { 0 };
    memcpy(out, frame + 6, 6);
    memcpy(out + 6, from->mac, 6);
    put16(out + 12, 0x0800);
    uint8_t *ip = out + 14;
    ip[0] = 0x45;
    put16(ip + 2, (unsigned)(20 + len));
    ip[8] = 64;
    ip[9] = (uint8_t)protocol;
    put32(ip + 12, NET | from->host);
    memcpy(ip + 16, frame + 26, 4);
    put16(ip + 10, fold(sum(ip, 20, 0)));
    memcpy(ip + 20, body, len);
    size_t checksum_at = protocol == 6 ? 16 : 6;
    put16(ip + 20 + checksum_at,
          fold(sum(ip + 20, len, sum(ip + 12, 8, protocol + (uint32_t)len))));
    if (write(wire, out, 34 + len) < 0)
        perror("write");
}

static void play_arp(const uint8_t *frame)
{
    const Pretend *who = find(get32(frame + 38));
    uint8_t out[42];
    if (get16(frame + 20) != 1 || !who)
        return;
    memcpy(out, frame, sizeof out);
    memcpy(out, frame + 6, 6);
    memcpy(out + 6, who->mac, 6);
    put16(out + 20, 2);
    memcpy(out + 22, who->mac, 6);
    memcpy(out + 28, frame + 38, 4);
    memcpy(out + 32, frame + 22, 10);
    if (write(wire, out, sizeof out) < 0)
        perror("write");
}

static void play_tcp(const Pretend *who, const uint8_t *frame, const uint8_t *tcp)
{
    uint8_t out[20] = { 0 };
    bool open = false;
    if ((tcp[13] & 0x12) != 0x02 || who->ignores_tcp) /* only new connections */
        return;
    for (int i = 0; i < 6; i++)
        open |= who->open[i] && who->open[i] == get16(tcp + 2);
    memcpy(out, tcp + 2, 2);
    memcpy(out + 2, tcp, 2);
    put32(out + 8, get32(tcp + 4) + 1);
    out[12] = 0x50;
    out[13] = open ? 0x12 : 0x14; /* SYN-ACK or RST-ACK */
    put16(out + 14, 64000);
    reply(who, frame, 6, out, sizeof out);
}

static void send_udp(const Pretend *from, const uint8_t *frame, const uint8_t *udp,
                     unsigned from_port, const uint8_t *data, size_t len)
{
    uint8_t out[400];
    put16(out, from_port);
    memcpy(out + 2, udp, 2);
    put16(out + 4, (unsigned)(8 + len));
    put16(out + 6, 0);
    memcpy(out + 8, data, len);
    reply(from, frame, 17, out, 8 + len);
}

static size_t put_label(uint8_t *out, const char *text)
{
    out[0] = (uint8_t)strlen(text);
    memcpy(out + 1, text, out[0]);
    return 1u + out[0];
}

/* Answers "what is the name of this address?", as a DNS server or as itself. */
static void play_reverse(const uint8_t *frame, const uint8_t *udp, size_t len, bool mdns)
{
    for (size_t i = 0; i < N_DEVICES; i++) {
        const Pretend *who = &devices[i];
        uint8_t question[NAMES_PACKET], out[300];
        size_t n = names_ask_reverse(question, get16(udp + 8), NET | who->host);
        if (len != 8 + n || memcmp(question + 12, udp + 20, n - 12) != 0 || !who->name ||
            who->naming != (mdns ? NAMED_BY_MDNS : NAMED_BY_ROUTER))
            continue;
        memcpy(out, question, n);
        put16(out + 2, 0x8400);
        put16(out + 6, 1);
        put16(out + n, 0xC00C); /* the name in the question */
        put16(out + n + 2, 12);
        put16(out + n + 4, 1);
        put32(out + n + 6, 120);
        size_t at = n + 12;
        at += put_label(out + at, who->name);
        at += put_label(out + at, mdns ? "local" : "home");
        out[at++] = 0;
        put16(out + n + 10, (unsigned)(at - n - 12));
        send_udp(mdns ? who : &devices[0], frame, udp, mdns ? 5353 : 53, out, at);
    }
}

static void play_netbios(const Pretend *who, const uint8_t *frame, const uint8_t *udp)
{
    uint8_t out[NAMES_PACKET + 60];
    if (who->naming != NAMED_BY_NETBIOS)
        return;
    size_t n = names_ask_netbios(out, get16(udp + 8)) - 4;
    put16(out + 2, 0x8400);
    put16(out + 4, 0);
    put16(out + 6, 1);
    put16(out + n, 0x21);
    put16(out + n + 2, 1);
    put32(out + n + 4, 0);
    put16(out + n + 8, 1 + 2 * 18);
    out[n + 10] = 2;
    uint8_t *row = out + n + 11;
    snprintf((char *)row, 17, "%-15s", "WORKGROUP");
    put16(row + 16, 0x8400); /* a group, to be skipped */
    snprintf((char *)row + 18, 17, "%-15s", who->name);
    put16(row + 34, 0x0400);
    send_udp(who, frame, udp, 137, out, n + 11 + 36);
}

static void *play(void *unused)
{
    uint8_t frame[2048] = { 0 };
    (void)unused;
    for (;;) {
        ssize_t len = read(wire, frame, sizeof frame);
        if (len > 0)
            atomic_fetch_add(&received, 1);
        if (len < 42)
            continue;
        if (get16(frame + 12) == 0x0806) {
            play_arp(frame);
            continue;
        }
        if (get16(frame + 12) != 0x0800 || frame[14] != 0x45)
            continue;
        uint32_t to = get32(frame + 30);
        const Pretend *who = find(to);
        const uint8_t *body = frame + 34;
        if (frame[23] == 6 && who && len >= 54)
            play_tcp(who, frame, body);
        if (frame[23] != 17 || len < 54)
            continue;
        size_t udp_len = get16(body + 4);
        if (udp_len < 20 || udp_len > (size_t)len - 34)
            continue;
        if (get16(body + 2) == 137 && who)
            play_netbios(who, frame, body);
        else if (get16(body + 2) == 53 && who == &devices[0])
            play_reverse(frame, body, udp_len, false);
        else if (get16(body + 2) == 5353 && to == 0xE00000FB)
            play_reverse(frame, body, udp_len, true);
    }
    return NULL;
}

/* ---- What devices say without being asked ---- */

static const uint8_t to_all[6] = { 255, 255, 255, 255, 255, 255 };

static void send_frame(const uint8_t *frame, size_t len)
{
    if (write(wire, frame, len) < 0)
        perror("write");
}

/* "This address is mine", or with claimed 0, "does anyone have this address?" */
static void announce_arp(const Pretend *who, bool claimed)
{
    uint8_t out[42] = { 0 };
    static const uint8_t start[] = { 8, 6, 0, 1, 8, 0, 6, 4, 0, 1 };
    memcpy(out, to_all, 6);
    memcpy(out + 6, who->mac, 6);
    memcpy(out + 12, start, sizeof start);
    memcpy(out + 22, who->mac, 6);
    if (claimed)
        put32(out + 28, NET | who->host);
    put32(out + 38, NET | who->host);
    send_frame(out, sizeof out);
}

/* A UDP packet to everyone, from an address or, with 0, from none. */
static void announce_udp(const Pretend *who, uint32_t from, uint32_t to, unsigned from_port,
                         unsigned to_port, const uint8_t *data, size_t len)
{
    uint8_t out[600] = { 0 };
    memcpy(out, to_all, 6);
    memcpy(out + 6, who->mac, 6);
    put16(out + 12, 0x0800);
    uint8_t *ip = out + 14;
    ip[0] = 0x45;
    put16(ip + 2, (unsigned)(28 + len));
    ip[8] = 255;
    ip[9] = 17;
    put32(ip + 12, from);
    put32(ip + 16, to);
    put16(ip + 10, fold(sum(ip, 20, 0)));
    put16(ip + 20, from_port);
    put16(ip + 22, to_port);
    put16(ip + 24, (unsigned)(8 + len));
    memcpy(ip + 28, data, len);
    send_frame(out, 42 + len);
}

static void announce_mdns(const Pretend *who)
{
    uint8_t out[120] = { 0 };
    size_t at = 12;
    out[2] = 0x84;
    out[7] = 1;
    at += put_label(out + at, who->name);
    at += put_label(out + at, "local");
    at++;
    put16(out + at, 1);
    put16(out + at + 2, 0x8001);
    put32(out + at + 4, 120);
    put16(out + at + 8, 4);
    put32(out + at + 10, NET | who->host);
    announce_udp(who, NET | who->host, 0xE00000FB, 5353, 5353, out, at + 14);
}

/* Joins the network the way a phone does. */
static void announce_dhcp(const Pretend *who, const char *name)
{
    uint8_t out[300] = { 1, 1, 6 };
    static const uint8_t options[] = { 0x63, 0x82, 0x53, 0x63, 53, 1, 3, 12 };
    memcpy(out + 28, who->mac, 6);
    memcpy(out + 236, options, sizeof options);
    size_t n = put_label(out + 244, name);
    out[244 + n] = 255;
    announce_udp(who, 0, 0xFFFFFFFF, 68, 67, out, sizeof out);
    announce_arp(who, false);
    announce_arp(who, true);
}

/* For the app: one device after the other, over and over. */
static void *keep_announcing(void *unused)
{
    (void)unused;
    for (unsigned i = 0;; i++) {
        const Pretend *who = &devices[i % N_DEVICES];
        sleep(2);
        if (who->host == 52)
            announce_dhcp(who, "Pixel-8");
        else if (who->naming == NAMED_BY_MDNS && who->name)
            announce_mdns(who);
        else
            announce_arp(who, true);
    }
    return NULL;
}

/* ---- The network ---- */

static void write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0 || write(fd, text, strlen(text)) < 0)
        die(path);
    close(fd);
}

static void run(const char *command)
{
    if (system(command) != 0) {
        fprintf(stderr, "Could not set up the pretend network: %s\n", command);
        exit(2);
    }
}

static void build_network(void)
{
    char text[256];
    snprintf(text, sizeof text, "0 %u 1", getuid());
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWUTS) != 0 ||
        sethostname("my-laptop", 9) != 0)
        die("Could not make a private network");
    write_file("/proc/self/setgroups", "deny");
    write_file("/proc/self/uid_map", text);
    int others = open("/proc/self/ns/net", O_RDONLY);
    if (others < 0 || unshare(CLONE_NEWNET) != 0)
        die("Could not make a private network");
    int computer = open("/proc/self/ns/net", O_RDONLY);

    run("ip link set lo up && ip link add home0 address a4:bb:6d:0a:0a:0a type veth peer name "
        "others");
    snprintf(text, sizeof text, "ip link set others netns /proc/%d/fd/%d", (int)getpid(), others);
    run(text);
    if (computer < 0 || setns(others, CLONE_NEWNET) != 0)
        die("setns");
    write_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1"); /* it talks by itself */
    run("ip link set others up");
    wire = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    struct sockaddr_ll end = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL),
                               .sll_ifindex = (int)if_nametoindex("others") };
    int yes = 1;
    if (wire < 0 || bind(wire, (struct sockaddr *)&end, sizeof end) != 0 ||
        setsockopt(wire, SOL_PACKET, PACKET_IGNORE_OUTGOING, &yes, sizeof yes) != 0)
        die("Could not play the other devices");
    if (setns(computer, CLONE_NEWNET) != 0)
        die("setns");
    write_file("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1");
    run("ip addr add 192.168.77.10/24 dev home0 && ip link set home0 up && "
        "ip route add default via 192.168.77.1 && "
        "ip neigh add 192.168.77.90 lladdr 3c:d9:2b:09:09:09 dev home0 nud stale");
}

/* ---- Checking what was found ---- */

typedef struct {
    Device found[64];
    size_t n;
} Found;

static void on_device(const Device *device, void *user)
{
    Found *all = user;
    size_t i = 0;
    while (i < all->n && all->found[i].address != device->address)
        i++;
    if (i == 64)
        return;
    all->found[i] = *device;
    all->n += i == all->n;
}

static void on_stage(DiscoverStage stage, void *user)
{
    (void)stage;
    (void)user;
}

static int failures;

static void check(bool ok, const char *who, const char *what)
{
    if (!ok) {
        printf("FAILED: %s: %s\n", who, what);
        failures++;
    }
}

static void check_device(const Found *all, const Pretend *want)
{
    char who[LAN_ADDRESS_LEN];
    const Device *device = NULL;
    lan_address_text(NET | want->host, who);
    for (size_t i = 0; i < all->n; i++)
        if (all->found[i].address == (NET | want->host))
            device = &all->found[i];
    check(device, who, "was not found");
    if (!device)
        return;
    unsigned n = 0;
    bool same = true;
    for (; n < 6 && want->open[n]; n++)
        same &= n < device->n_open && device->open[n] == want->open[n];
    check(same && device->n_open == n, who, "has other open ports");
    check(strcmp(device->name, want->name ? want->name : "") == 0, who, "has another name");
    check(device->has_mac && memcmp(device->mac, want->mac, 6) == 0, who,
          "has another hardware address");
    check(device_kind(device) == want->kind, who, "is taken for something else");
    printf("  %-15s %-18s %-34s %u open\n", who, device->name[0] ? device->name : "-",
           device->maker[0] ? device->maker : "-", device->n_open);
}

static pthread_mutex_t hearing = PTHREAD_MUTEX_INITIALIZER;

static void on_heard(const CapturedPacket *packet, void *user)
{
    pthread_mutex_lock(&hearing);
    device_watch_packet(user, &packet->info, packet->data, packet->time);
    pthread_mutex_unlock(&hearing);
}

static void check_heard(const DeviceWatch *watch, unsigned host, unsigned how, const char *name)
{
    char who[LAN_ADDRESS_LEN];
    const Pretend *want = find(NET | host);
    const HeardDevice *device = NULL;
    lan_address_text(NET | host, who);
    for (size_t i = 0; i < device_watch_count(watch); i++)
        if (device_watch_device(watch, i)->address == (NET | host))
            device = device_watch_device(watch, i);
    check(device, who, "was not heard");
    if (!device)
        return;
    check(device->heard == how, who, "was heard in another way");
    check(strcmp(device->name, name) == 0, who, "gave another name");
    check(device->has_mac && memcmp(device->mac, want->mac, 6) == 0, who,
          "gave another hardware address");
    printf("  %-15s %-18s heard\n", who, name[0] ? name : "-");
}

/* Only listens. This computer must stay silent all the while. */
static void test_listening(void)
{
    const AddressRange range = { NET + 1, NET + 254 };
    char error[CAPTURE_ERROR_LEN];
    Capture *capture;
    DeviceWatch *watch = device_watch_new(&range);
    unsigned before = atomic_load(&received);

    if (!watch || capture_start("home0", device_watch_filter, on_heard, watch, &capture, error)) {
        check(false, "listening", watch ? error : "out of memory");
        return;
    }
    announce_arp(find(NET | 23), true);
    announce_arp(find(NET | 60), false); /* only asks, so it is not there yet */
    announce_mdns(find(NET | 40));
    announce_dhcp(find(NET | 52), "Pixel-8");
    usleep(700 * 1000);
    capture_stop(capture);

    check_heard(watch, 23, HEARD_ARP, "");
    check_heard(watch, 40, HEARD_MDNS, "living-room-tv");
    check_heard(watch, 52, HEARD_ARP | HEARD_DHCP, "Pixel-8");
    check(device_watch_count(watch) == 3, "listening", "heard a wrong number of devices");
    check(atomic_load(&received) == before, "listening", "sent something");
    device_watch_free(watch);
}

/* ---- The user's own rules during a search ---- */

static SearchTraffic searching;

static bool from_search(const PacketInfo *info, const uint8_t *data, void *user)
{
    (void)user;
    return search_traffic_has(&searching, info, data);
}

static void on_watched(const CapturedPacket *packet, void *user)
{
    pthread_mutex_lock(&hearing);
    attack_watch_packet(user, &packet->info, packet->data, packet->time);
    pthread_mutex_unlock(&hearing);
}

/* This rule matches every packet, so each one must be put down to the search, apart
 * from what the television sends without being asked. */
static AttackWatch *watch_search(const AddressRange *range, Capture **capture)
{
    char error[CAPTURE_ERROR_LEN], filter[ATTACK_FILTER_LEN];
    AttackWatch *watch = attack_watch_new();
    attack_watch_set_rules(watch, rules_read("alert ip any any -> any any (sid:1000001;)"));
    search_traffic_begin(&searching, range);
    attack_watch_set_search(watch, from_search, NULL);
    attack_watch_filter(watch, filter);
    if (capture_start("home0", filter, on_watched, watch, capture, error)) {
        check(false, "watching", error);
        *capture = NULL;
    }
    return watch;
}

static void check_watched(AttackWatch *watch, Capture *capture)
{
    char text[512];
    unsigned long own = 0, others = 0;
    announce_mdns(find(NET | 40));
    usleep(500 * 1000);
    if (capture)
        capture_stop(capture);
    for (size_t i = 0; i < attack_watch_count(watch); i++) {
        const Alert *alert = attack_watch_alert(watch, i);
        *(alert->by_search ? &own : &others) += alert->count;
        if (alert->by_search || strcmp(alert->source, "192.168.77.40") == 0)
            continue;
        alert_detail(alert, text, sizeof text);
        check(false, "the search set off a rule", text);
    }
    check(own > 100 && others == 1, "watching", "saw a wrong number of packets");
    printf("  %lu packets of the search, %lu of others\n", own, others);
    attack_watch_free(watch);
}

static int test(void)
{
    static Found all;
    const AddressRange range = { NET + 1, NET + 254 };
    const DiscoverEvents events = { on_device, on_stage, &all };
    struct timespec before, after;
    char suggestion[32] = "";
    check(lan_suggest(suggestion, sizeof suggestion) &&
              strcmp(suggestion, "192.168.77.0/24") == 0, suggestion, "is a wrong suggestion");

    test_listening();
    Capture *capture;
    AttackWatch *watch = watch_search(&range, &capture);
    clock_gettime(CLOCK_MONOTONIC, &before);
    check(discover_run(&range, &events, NULL) == 0, "search", "failed");
    clock_gettime(CLOCK_MONOTONIC, &after);
    check_watched(watch, capture);
    for (size_t i = 0; i < N_DEVICES; i++)
        check_device(&all, &devices[i]);
    check(all.n == N_DEVICES + 1, "search", "found a wrong number of devices");
    bool has_self = false;
    for (size_t i = 0; i < all.n; i++) {
        has_self |= all.found[i].is_self && all.found[i].address == (NET | SELF) &&
                    strcmp(all.found[i].name, "my-laptop") == 0;
        check(all.found[i].address != (NET | GONE), "192.168.77.90", "left, but is still listed");
    }
    check(has_self, "192.168.77.10", "was not recognised as this computer");

    atomic_bool cancel = true;
    all.n = 0;
    check(discover_run(&range, &events, &cancel) == 0 && all.n <= 1, "search", "did not stop");
    printf("home_lab: %zu devices in %.1f s, %d failures\n", N_DEVICES + 1,
           (double)(after.tv_sec - before.tv_sec) + (double)(after.tv_nsec - before.tv_nsec) / 1e9,
           failures);
    return failures > 0;
}

int main(int argc, char *argv[])
{
    pthread_t thread;
    build_network();
    if (pthread_create(&thread, NULL, play, NULL) != 0)
        die("pthread_create");
    if (argc < 2)
        return test();
    pid_t app = fork();
    if (app == 0) {
        /* Without the session bus, a copy that is already open is left alone. */
        setenv("DBUS_SESSION_BUS_ADDRESS", "disabled:", 1);
        execvp(argv[1], argv + 1);
        perror(argv[1]);
        _exit(127);
    }
    if (pthread_create(&thread, NULL, keep_announcing, NULL) != 0)
        die("pthread_create");
    int status = 0;
    waitpid(app, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
