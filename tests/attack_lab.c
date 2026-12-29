/*
 * Plays attacks against NetWatch inside a private network that exists only in
 * this process: a virtual cable with one end for the "computer" and one for the
 * "attacker". Linux gives it no route to the real network, so nothing can leave.
 * Needs no administrator rights.
 *
 *   attack_lab            captures the attacks for real and checks the alerts
 *   attack_lab ./netwatch opens the app in there and repeats the attacks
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
#include <unistd.h>

#include "../src/attack_watch.h"
#include "../src/capture.h"
#include "../src/router.h"

#define COMPUTER "10.66.0.1"
#define ATTACKER "10.66.0.66"
#define ROUTER "10.66.0.254"

static const uint8_t router_mac[6] = {2, 0, 0, 0, 0, 0xFE};
static const uint8_t computer_mac[6] = {2, 0, 0, 0, 0, 1};
static const uint8_t attacker_mac[6] = {2, 0, 0, 0, 0, 0x66};

static int wire = -1; /* the attacker's end of the cable */
static struct sockaddr_ll wire_address;

static void die(const char *what)
{
    perror(what);
    exit(2);
}

static void write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0 || write(fd, text, strlen(text)) < 0)
        die(path);
    close(fd);
}

static void build_network(void)
{
    char map[64];
    snprintf(map, sizeof map, "0 %u 1", getuid());
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0)
        die("Could not make a private network");
    write_file("/proc/self/setgroups", "deny");
    write_file("/proc/self/uid_map", map);

    /* The attacker gets a network of its own, or capturing on every interface
     * would see each packet twice: leaving one end and arriving at the other. */
    int attacker = open("/proc/self/ns/net", O_RDONLY);
    if (attacker < 0 || unshare(CLONE_NEWNET) != 0)
        die("Could not make a private network");
    int computer = open("/proc/self/ns/net", O_RDONLY);
    char command[256];
    snprintf(command, sizeof command,
             "ip link add net0 address 02:00:00:00:00:01 type veth peer name attacker && "
             "ip link set attacker netns /proc/%d/fd/%d", (int)getpid(), attacker);
    if (computer < 0 || system(command) != 0)
        die("Could not set up the private network");

    if (setns(attacker, CLONE_NEWNET) != 0 || system("ip link set attacker up") != 0)
        die("Could not set up the attacker's end");
    wire = socket(AF_PACKET, SOCK_RAW, 0);
    wire_address = (struct sockaddr_ll){.sll_family = AF_PACKET,
                                        .sll_ifindex = (int)if_nametoindex("attacker"),
                                        .sll_halen = 6};
    if (wire < 0 || !wire_address.sll_ifindex || setns(computer, CLONE_NEWNET) != 0)
        die("Could not reach the attacker's end");

    if (system("ip link set lo up && ip addr add " COMPUTER "/24 dev net0 && "
               "ip link set net0 up && ip route add default via " ROUTER " && "
               "ip neigh replace " ROUTER " lladdr 02:00:00:00:00:fe dev net0 nud reachable") != 0)
        die("Could not set up the private network");
    close(attacker);
    close(computer);
}

static void send_frame(const uint8_t *frame, size_t size)
{
    while (sendto(wire, frame, size, 0, (struct sockaddr *)&wire_address, sizeof wire_address) < 0)
        if (errno != ENOBUFS && errno != EINTR)
            die("send");
}

static uint16_t checksum(const uint8_t *p, size_t size, uint32_t sum)
{
    for (size_t i = 0; i + 1 < size; i += 2)
        sum += (uint32_t)(p[i] << 8 | p[i + 1]);
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

static void put16(uint8_t *p, unsigned value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void send_tcp(uint32_t source, unsigned source_port, unsigned port, uint8_t flags)
{
    uint8_t f[14 + 20 + 20] = {0};
    uint8_t *ip = f + 14, *tcp = ip + 20;

    memcpy(f, computer_mac, 6);
    memcpy(f + 6, attacker_mac, 6);
    put16(f + 12, ETHERTYPE_IP);
    ip[0] = 0x45;
    put16(ip + 2, 40);
    ip[8] = 64;
    ip[9] = IPPROTO_TCP;
    source = htonl(source);
    memcpy(ip + 12, &source, 4);
    inet_pton(AF_INET, COMPUTER, ip + 16);
    put16(ip + 10, checksum(ip, 20, 0));
    put16(tcp, source_port);
    put16(tcp + 2, port);
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    put16(tcp + 14, 1024);
    /* The pseudo-header is the two addresses, the protocol and the length. */
    put16(tcp + 16, checksum(ip + 12, 28, IPPROTO_TCP + 20));
    send_frame(f, sizeof f);
}

static void send_router_claim(const uint8_t *mac)
{
    uint8_t f[14 + 28] = {0};
    memcpy(f, computer_mac, 6);
    memcpy(f + 6, mac, 6);
    put16(f + 12, ETHERTYPE_ARP);
    put16(f + 14, 1);
    put16(f + 16, ETHERTYPE_IP);
    f[18] = 6;
    f[19] = 4;
    put16(f + 20, 2); /* a reply */
    memcpy(f + 22, mac, 6);
    inet_pton(AF_INET, ROUTER, f + 28);
    memcpy(f + 32, computer_mac, 6);
    inet_pton(AF_INET, COMPUTER, f + 38);
    send_frame(f, sizeof f);
}

static void play_scan(unsigned ports)
{
    for (unsigned port = 1; port <= ports; port++) {
        send_tcp(ntohl(inet_addr(ATTACKER)), 40000, port, TCP_SYN);
        usleep(1000);
    }
}

static void play_flood(unsigned connections)
{
    for (unsigned i = 0; i < connections; i++) {
        send_tcp(ntohl(inet_addr("10.66.0.100")) + i % 100, 1024 + i, 8000, TCP_SYN);
        usleep(1000);
    }
}

static void play_impostor(unsigned claims)
{
    for (unsigned i = 0; i < claims; i++) {
        send_router_claim(attacker_mac);
        send_router_claim(router_mac);
        usleep(200000);
    }
}

/* ---- Checking the alerts ---- */

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static AttackWatch *watch;
static int failures;

static void on_packet(const CapturedPacket *packet, void *user)
{
    (void)user;
    pthread_mutex_lock(&lock);
    attack_watch_packet(watch, &packet->info, packet->data, packet->time);
    pthread_mutex_unlock(&lock);
}

static void expect(bool ok, const char *what)
{
    printf("%s  %s\n", ok ? "ok  " : "FAIL", what);
    failures += !ok;
}

/* Waits for the capture to catch up, then checks the newest alert. */
static void expect_alert(size_t total, AlertKind kind, const char *source, unsigned long count,
                         const char *what)
{
    char text[512];
    usleep(500000);
    pthread_mutex_lock(&lock);
    size_t n = attack_watch_count(watch);
    const Alert *a = n ? attack_watch_alert(watch, n - 1) : NULL;
    expect(n == total && a && a->kind == kind && a->count == count &&
               (!source || !strcmp(a->source, source)), what);
    for (size_t i = n == total && n ? n - 1 : 0; i < n; i++) {
        alert_title(attack_watch_alert(watch, i), text, sizeof text);
        printf("      %s\n", text);
        alert_detail(attack_watch_alert(watch, i), text, sizeof text);
        printf("      %s\n", text);
    }
    pthread_mutex_unlock(&lock);
}

static int connect_to(const char *address, unsigned port)
{
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    inet_pton(AF_INET, address, &to.sin_addr);
    int result = connect(fd, (struct sockaddr *)&to, sizeof to);
    close(fd);
    return result;
}

/* Sends text both ways over a real connection. Only one way is to the server. */
static void talk(unsigned port, const char *text)
{
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(server, (struct sockaddr *)&at, sizeof at) || listen(server, 1) ||
        connect(client, (struct sockaddr *)&at, sizeof at))
        die("talk");
    int other = accept(server, NULL, NULL);
    if (write(client, text, strlen(text)) < 0 || write(other, text, strlen(text)) < 0)
        die("talk");
    usleep(100000);
    close(client);
    close(other);
    close(server);
}

static void send_message(unsigned port)
{
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (sendto(fd, "hi", 2, 0, (struct sockaddr *)&to, sizeof to) != 2)
        die("send_message");
    close(fd);
}

static int check(void)
{
    /* Ports that nothing else here uses, so that the other checks stay quiet. */
    static const char lab_rules[] =
        "alert tcp any any -> $HOME_NET 2323 (msg:\"Telnet attempt\"; flags:S; sid:1000001;)\n"
        "alert tcp any any -> any 8081 (msg:\"Password in the clear\"; "
        "flow:to_server,established; content:\"PASSWORD=\"; nocase; sid:1000002;)\n"
        "alert udp any any -> any 5353 (msg:\"Many messages\"; "
        "detection_filter:track by_src, count 5, seconds 60; sid:1000003;)\n";
    char error[CAPTURE_ERROR_LEN], filter[ATTACK_FILTER_LEN];
    Capture *capture;
    Router router;

    expect(router_find(&router) && !strcmp(router.address, ROUTER) &&
               !strcmp(router.device, "net0") && router.has_mac &&
               !memcmp(router.mac, router_mac, 6), "finds the router and its hardware address");

    watch = attack_watch_new();
    attack_watch_set_router(watch, router.address, router.mac);
    attack_watch_set_rules(watch, rules_read(lab_rules));
    attack_watch_filter(watch, filter);
    if (capture_start("any", filter, on_packet, NULL, &capture, error) != CAPTURE_OK) {
        printf("FAIL  %s\n", error);
        return 1;
    }

    struct sockaddr_in here = {.sin_family = AF_INET, .sin_port = htons(8080)};
    int server = socket(AF_INET, SOCK_STREAM, 0);
    bind(server, (struct sockaddr *)&here, sizeof here);
    listen(server, 64);
    int connected = 0;
    for (int i = 0; i < 300; i++) {
        connected += connect_to("127.0.0.1", 8080) == 0;
        close(accept(server, NULL, NULL));
    }
    for (int i = 0; i < 5; i++)
        send_router_claim(router_mac);
    usleep(500000);
    pthread_mutex_lock(&lock);
    expect(connected == 300 && attack_watch_count(watch) == 0, "300 normal connections raise nothing");
    pthread_mutex_unlock(&lock);

    /* 100 ports, and 8080 from the connections above. */
    for (unsigned port = 1; port <= 100; port++)
        connect_to("127.0.0.1", port);
    expect_alert(1, ALERT_SCAN, "127.0.0.1", 101, "a scan by a program on this computer");
    play_scan(1000);
    expect_alert(2, ALERT_SCAN, ATTACKER, 1000, "a scan from the network");
    play_flood(2000);
    expect_alert(3, ALERT_FLOOD, NULL, 2000, "a flood from 100 faked addresses");
    play_impostor(5);
    expect_alert(4, ALERT_ROUTER, NULL, 5, "an impostor answering for the router");

    for (int i = 0; i < 3; i++)
        send_tcp(ntohl(inet_addr(ATTACKER)), 40000, 2323, TCP_SYN);
    expect_alert(5, ALERT_RULE, ATTACKER, 3, "the user's rule for a port");
    talk(8081, "user=me&Password=hunter2");
    expect_alert(6, ALERT_RULE, "127.0.0.1", 1, "the user's rule for text in a connection");
    for (int i = 0; i < 8; i++)
        send_message(5353);
    expect_alert(7, ALERT_RULE, "127.0.0.1", 3, "the user's rule for repeated messages");

    expect(capture_stats(capture).dropped == 0, "no packets missed");
    capture_stop(capture);
    attack_watch_free(watch);
    close(server);
    puts(failures ? "attack_lab: FAILED" : "attack_lab: all checks passed");
    return failures != 0;
}

/* ---- Showing them in the app ---- */

static int demo(char *argv[])
{
    pid_t app = fork();
    if (app == 0) {
        /* Without the session bus, a copy that is already open is left alone. */
        setenv("DBUS_SESSION_BUS_ADDRESS", "disabled:", 1);
        execvp(argv[0], argv);
        die(argv[0]);
    }
    puts("Open the Alerts page and choose Watch. The attacks start in 15 seconds and repeat.\n"
         "Everything happens in a private network inside this program.");
    for (unsigned second = 1;; second++) {
        int status;
        sleep(1);
        if (waitpid(app, &status, WNOHANG) != 0)
            return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
        switch (second % 60) {
        case 15: play_scan(1000); break;
        case 20: play_flood(3000); break;
        case 25: play_impostor(20); break;
        }
    }
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    build_network();
    return argc > 1 ? demo(argv + 1) : check();
}
