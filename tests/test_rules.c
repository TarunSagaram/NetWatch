#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/attack_watch.h"
#include "../src/rules.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

static int hits;
static uint32_t last_sid;

static void on_hit(const RuleName *rule, const PacketInfo *info, void *user)
{
    (void)info;
    (void)user;
    hits++;
    last_sid = rule->sid;
}

static RuleSet *read_one(const char *text)
{
    RuleSet *set = rules_read(text);
    if (rules_count(set) != 1 || rules_problem_count(set))
        printf("FAIL not read: %s\n     %s\n", text,
               rules_problem_count(set) ? rules_problem(set, 0)->text : "");
    failures += rules_count(set) != 1 || rules_problem_count(set);
    return set;
}

static PacketInfo packet(Protocol protocol, const char *src, int sport, const char *dst, int dport,
                         size_t length)
{
    PacketInfo p = {.protocol = protocol, .payload_length = (uint32_t)length};
    p.has_ports = protocol == PROTO_TCP || protocol == PROTO_UDP;
    snprintf(p.src, sizeof p.src, "%s", src);
    snprintf(p.dst, sizeof p.dst, "%s", dst);
    p.src_port = (uint16_t)sport;
    p.dst_port = (uint16_t)dport;
    return p;
}

static int hit_count(RuleSet *set, const PacketInfo *info, const void *data, int64_t now)
{
    hits = 0;
    rules_packet(set, info, data ? data : (const void *)"", now, on_hit, NULL);
    return hits;
}

/* Whether a rule for this traffic matches a TCP packet. */
static bool sides(const char *header, const char *src, int sport, const char *dst, int dport)
{
    char text[600];
    snprintf(text, sizeof text, "alert %s (sid:1;)", header);
    RuleSet *set = read_one(text);
    PacketInfo p = packet(PROTO_TCP, src, sport, dst, dport, 0);
    bool matched = hit_count(set, &p, NULL, 0) == 1;
    rules_free(set);
    return matched;
}

static bool options(const char *protocol, const char *text, const PacketInfo *info,
                    const void *data)
{
    char line[1000];
    snprintf(line, sizeof line, "alert %s any any -> any any (%s sid:1;)", protocol, text);
    RuleSet *set = read_one(line);
    bool matched = hit_count(set, info, data, 0) == 1;
    rules_free(set);
    return matched;
}

static bool content(const char *text, const void *data, size_t length)
{
    PacketInfo p = packet(PROTO_UDP, "10.0.0.1", 1, "10.0.0.2", 2, length);
    /* An exact copy, so that reading past its end is noticed. */
    uint8_t *copy = malloc(length + 1);
    memcpy(copy, data, length);
    copy = realloc(copy, length ? length : 1);
    bool matched = options("udp", text, &p, copy);
    free(copy);
    return matched;
}
#define CONTENT(text, data) content(text, data, sizeof data - 1)

static void test_sides(void)
{
    const char *me = "192.168.1.5", *web = "93.184.1.2";
    CHECK(sides("tcp any any -> any any", web, 5, me, 80));
    CHECK(sides("tcp any any -> 192.168.1.5 80", web, 5, me, 80));
    CHECK(!sides("tcp any any -> 192.168.1.5 80", me, 80, web, 5));
    CHECK(sides("tcp any any <> 192.168.1.5 80", me, 80, web, 5));
    CHECK(sides("tcp $EXTERNAL_NET any -> $HOME_NET any", web, 5, me, 80));
    CHECK(!sides("tcp $EXTERNAL_NET any -> $HOME_NET any", me, 5, me, 80));
    CHECK(sides("ip any any -> 192.168.0.0/16 any", web, 5, me, 80));
    CHECK(!sides("udp any any -> any any", web, 5, me, 80));
    CHECK(sides("tcp any any -> 192.168.1.4/31 any", web, 5, me, 80));
    CHECK(!sides("tcp any any -> 192.168.1.6/31 any", web, 5, me, 80));
    CHECK(sides("tcp any any -> [10.0.0.0/8, 192.168.1.0/24,!192.168.1.9] any", web, 5, me, 80));
    CHECK(!sides("tcp any any -> [10.0.0.0/8,192.168.1.0/24,!192.168.1.5] any", web, 5, me, 80));
    CHECK(!sides("tcp any any -> ![10.0.0.0/8,192.168.1.0/24] any", web, 5, me, 80));
    CHECK(sides("tcp any any -> any [22,80:90]", web, 5, me, 80));
    CHECK(!sides("tcp any any -> any [22,80:90,!85]", web, 5, me, 85));
    CHECK(sides("tcp any any -> any 1024:", web, 5, me, 1024));
    CHECK(!sides("tcp any any -> any :1024", web, 5, me, 1025));
    CHECK(sides("tcp any any -> any !80", web, 5, me, 443));

    /* IPv6, and no mixing with IPv4 */
    CHECK(sides("tcp any any -> 2001:db8::/33 any", "::1", 5, "2001:db8:7fff::1", 80));
    CHECK(!sides("tcp any any -> 2001:db8::/33 any", "::1", 5, "2001:db8:8000::1", 80));
    CHECK(sides("tcp $HOME_NET any -> any any", "fe80::1", 5, "::1", 80));
    CHECK(!sides("tcp any any -> 0.0.0.0/0 any", "::1", 5, "2001:db8::1", 80));
    CHECK(sides("tcp any any -> 0.0.0.0/0 any", web, 5, me, 80));

    PacketInfo p = packet(PROTO_TCP, web, 5, "10.1.1.1", 8443, 0);
    RuleSet *set = rules_read("ipvar HOME_NET [10.1.0.0/16,192.168.1.0/24]\n"
                              "portvar WEB [80,8443]\r\n# a comment \\\n\n"
                              "alert tcp $EXTERNAL_NET any -> \\\r\n  $HOME_NET \\\n $WEB (sid:7;)\n"
                              "alert tcp any any -> any 1 (sid:8; oops;)");
    CHECK(rules_count(set) == 1 && hit_count(set, &p, NULL, 0) == 1 && last_sid == 7);
    CHECK(rules_problem_count(set) == 1 && rules_problem(set, 0)->line == 8);
    rules_free(set);
}

static void test_options(void)
{
    PacketInfo p = packet(PROTO_TCP, "10.0.0.1", 1, "10.0.0.2", 2, 100);
    static const uint8_t zeros[100];
    p.tcp_flags = TCP_SYN | TCP_ACK;
    CHECK(options("tcp", "flags:SA;", &p, zeros));
    CHECK(!options("tcp", "flags:S;", &p, zeros));
    CHECK(options("tcp", "flags:S,A;", &p, zeros));
    CHECK(options("tcp", "flags:S+;", &p, zeros) && options("tcp", "flags:+S,CE;", &p, zeros));
    CHECK(options("tcp", "flags:*FS,12;", &p, zeros) && !options("tcp", "flags:*FR;", &p, zeros));
    CHECK(options("tcp", "flags:!FR;", &p, zeros) && !options("tcp", "flags:!SR;", &p, zeros));
    CHECK(!options("tcp", "flags:0;", &p, zeros));
    p.tcp_flags = 0;
    CHECK(options("tcp", "flags:0;", &p, zeros));

    CHECK(options("tcp", "dsize:100;", &p, zeros) && !options("tcp", "dsize:!100;", &p, zeros));
    CHECK(options("tcp", "dsize:>99;", &p, zeros) && !options("tcp", "dsize:>100;", &p, zeros));
    CHECK(options("tcp", "dsize:>=100;", &p, zeros) && !options("tcp", "dsize:<100;", &p, zeros));
    CHECK(options("tcp", "dsize:<=100;", &p, zeros));
    CHECK(options("tcp", "dsize:99<>101;", &p, zeros) && !options("tcp", "dsize:100<>200;", &p, zeros));
    CHECK(options("tcp", "dsize:100 <=> 200;", &p, zeros));

    PacketInfo ping = packet(PROTO_ICMP, "10.0.0.1", 0, "10.0.0.2", 0, 100);
    ping.has_icmp = true;
    ping.icmp_type = 8;
    CHECK(options("icmp", "itype:8; icode:0;", &ping, zeros));
    CHECK(!options("icmp", "itype:0;", &ping, zeros) && !options("icmp", "icode:>0;", &ping, zeros));
    CHECK(options("ip", "", &ping, zeros));
    ping.protocol = PROTO_ICMPV6;
    ping.icmp_type = 128;
    CHECK(options("icmp", "itype:128;", &ping, zeros));

    CHECK(options("tcp", "msg:\"a; b\\\"c\\\\\"; rev:3; classtype:x; reference:url,a.b/c;"
                         "metadata:k v, k w; priority:1; gid:1;", &p, zeros));
}

static void test_contents(void)
{
    CHECK(CONTENT("content:\"world\";", "hello world"));
    CHECK(!CONTENT("content:\"World\";", "hello world"));
    CHECK(CONTENT("content:\"World\"; nocase;", "hello wORLD"));
    CHECK(CONTENT("content:\"World\",nocase;", "hello wORLD"));
    CHECK(!CONTENT("content:!\"world\";", "hello world"));
    CHECK(CONTENT("content:!\"moon\";", "hello world"));
    CHECK(!CONTENT("content:!\"moon\";", "")); /* nothing was sent */
    CHECK(CONTENT("content:\"|68 65|l|6C6f|\";", "hello world"));
    CHECK(CONTENT("content:\"a\\;b\\|c\\\"\";", "xa;b|c\"x"));
    CHECK(CONTENT("content:\"|00 ff|\";", "a\0\xff"));
    CHECK(!CONTENT("content:\"hello world!\";", "hello world"));

    CHECK(CONTENT("content:\"b\"; offset:1; depth:1;", "abc"));
    CHECK(CONTENT("content:\"b\", offset 1, depth 1;", "abc"));
    CHECK(!CONTENT("content:\"b\"; offset:2;", "abc"));
    CHECK(!CONTENT("content:\"c\"; depth:2;", "abc"));
    CHECK(CONTENT("content:!\"c\"; depth:2;", "abc"));
    CHECK(!CONTENT("content:\"b\"; offset:60000;", "abc"));

    CHECK(CONTENT("content:\"ab\"; content:\"cd\"; distance:0;", "abcd"));
    CHECK(!CONTENT("content:\"cd\"; content:\"ab\"; distance:0;", "abcd"));
    CHECK(CONTENT("content:\"cd\"; content:\"ab\";", "abcd")); /* any order without distance */
    CHECK(CONTENT("content:\"ab\"; content:\"cd\"; distance:1;", "abxcd"));
    CHECK(!CONTENT("content:\"ab\"; content:\"cd\"; distance:2;", "abxcd"));
    CHECK(CONTENT("content:\"ab\"; content:\"cd\"; within:3;", "abxcd"));
    CHECK(!CONTENT("content:\"ab\"; content:\"cd\"; within:2;", "abxcd"));
    CHECK(CONTENT("content:\"ab\"; content:\"cd\"; distance:1; within:2;", "abxcd"));
    CHECK(CONTENT("content:\"cd\"; content:\"ab\"; distance:-4;", "abcd"));
    CHECK(!CONTENT("content:\"cd\"; content:\"ab\"; distance:-3;", "abcd"));
    /* Only the second "ab" is followed by "cd". */
    CHECK(CONTENT("content:\"ab\"; content:\"cd\"; within:2;", "ab ab abcd ab"));
    CHECK(CONTENT("content:\"ab\"; content:!\"cd\"; within:2;", "abcd abx"));
    CHECK(!CONTENT("content:\"ab\"; content:!\"cd\"; within:2;", "abcd abcd"));
    CHECK(CONTENT("content:\"ab\"; content:!\"cd\"; within:2; content:\"ef\"; within:2;", "abcd abef"));
    CHECK(!CONTENT("content:\"ab\"; content:!\"x\"; distance:0; content:\"ef\"; distance:0;", "abefx"));
}

/* Compares the matcher with the plain way of trying every place. */
static bool slowly(const uint8_t *data, int size, const int c[][5], int n, int i, int end)
{
    if (i == n)
        return true;
    for (int at = 0; at + c[i][1] <= size; at++) {
        bool same = true;
        for (int k = 0; k < c[i][1]; k++)
            same &= data[at + k] == c[i][0];
        bool here = same && (!c[i][2] || (at >= end + c[i][3] &&
                                          at + c[i][1] <= end + c[i][3] + c[i][4]));
        if (here && slowly(data, size, c, n, i + 1, at + c[i][1]))
            return true;
    }
    return false;
}

static void test_random_contents(void)
{
    int matched = 0;
    srand(1);
    for (int round = 0; round < 20000; round++) {
        uint8_t data[24];
        int size = 1 + rand() % 24, n = 1 + rand() % 4, c[4][5];
        char text[400] = "";
        for (int i = 0; i < size; i++)
            data[i] = (uint8_t)('a' + rand() % 3);
        for (int i = 0; i < n; i++) {
            char one[90], bytes[4] = "";
            c[i][0] = 'a' + rand() % 3;
            c[i][1] = 1 + rand() % 3;
            c[i][2] = rand() % 4 != 0;
            c[i][3] = rand() % 9 - 4;
            c[i][4] = c[i][1] + rand() % 3;
            memset(bytes, c[i][0], (size_t)c[i][1]);
            snprintf(one, sizeof one, c[i][2] ? "content:\"%s\"; distance:%d; within:%d; " : "content:\"%s\"; ",
                     bytes, c[i][3], c[i][4]);
            strcat(text, one);
        }
        bool expected = slowly(data, size, (const int (*)[5])c, n, 0, 0);
        CHECK(content(text, data, (size_t)size) == expected);
        matched += expected;
        if (failures > 5)
            return;
    }
    CHECK(matched > 1000 && matched < 19000);
}

static void test_flow(void)
{
    static const char hi[] = "hi";
    RuleSet *set = rules_read("alert tcp any any -> any any (flow:to_server,established; content:\"hi\"; sid:1;)\n"
                              "alert tcp any any -> any any (flow:from_server; content:\"hi\"; sid:2;)\n"
                              "alert tcp any any -> any any (flow:not_established; flags:S; sid:3;)\n"
                              "alert tcp any any -> any any (flow:stateless; content:\"hi\"; sid:4;)\n");
    CHECK(rules_count(set) == 4);
    PacketInfo out = packet(PROTO_TCP, "10.0.0.1", 5000, "10.0.0.2", 80, 0);
    PacketInfo in = packet(PROTO_TCP, "10.0.0.2", 80, "10.0.0.1", 5000, 0);
    PacketInfo say = out, reply = in;
    say.payload_length = reply.payload_length = 2;
    say.tcp_flags = reply.tcp_flags = TCP_ACK | TCP_PSH;

    CHECK(hit_count(set, &say, hi, 0) == 1 && last_sid == 4); /* began before watching */
    out.tcp_flags = TCP_SYN;
    CHECK(hit_count(set, &out, NULL, 1) == 1 && last_sid == 3);
    CHECK(hit_count(set, &say, hi, 2) == 1 && last_sid == 4);
    in.tcp_flags = TCP_SYN | TCP_ACK;
    CHECK(hit_count(set, &in, NULL, 3) == 0);
    out.tcp_flags = TCP_ACK;
    hit_count(set, &out, NULL, 4);

    /* Unfinished connections from faked addresses do not make it forget this one. */
    for (int i = 0; i < 200000; i++) {
        PacketInfo fake = packet(PROTO_TCP, "10.0.0.3", i % 60000, "10.0.0.2", 80, 0);
        snprintf(fake.src, sizeof fake.src, "11.%d.%d.%d", i >> 16, i >> 8 & 255, i & 255);
        fake.tcp_flags = TCP_SYN;
        hit_count(set, &fake, NULL, 5 + i);
    }
    CHECK(hit_count(set, &say, hi, 300000) == 2);
    CHECK(hit_count(set, &reply, hi, 300001) == 2);

    /* The same ports again, the other way round */
    out.tcp_flags = TCP_FIN | TCP_ACK;
    hit_count(set, &out, NULL, 300002);
    in.tcp_flags = TCP_SYN;
    CHECK(hit_count(set, &in, NULL, 300003) == 1);
    CHECK(hit_count(set, &say, hi, 300004) == 2 && last_sid == 4);
    rules_free(set);
}

/* How many of n matches, one per second, set off an alert */
static int rate(const char *option, int n)
{
    char text[300];
    int total = 0;
    snprintf(text, sizeof text, "alert tcp any any -> any 22 (%s; sid:1;)", option);
    RuleSet *set = read_one(text);
    PacketInfo p = packet(PROTO_TCP, "10.0.0.1", 1, "10.0.0.2", 22, 0);
    PacketInfo other = packet(PROTO_TCP, "10.0.0.9", 1, "10.0.0.8", 22, 0);
    CHECK(hit_count(set, &other, NULL, 0) == (strstr(option, "limit") != NULL));
    for (int i = 0; i < n; i++)
        total += hit_count(set, &p, NULL, i * INT64_C(1000000));
    rules_free(set);
    return total;
}

static void test_rates(void)
{
    CHECK(rate("detection_filter:track by_src, count 5, seconds 60", 5) == 0);
    CHECK(rate("detection_filter:track by_src, count 5, seconds 60", 8) == 3);
    CHECK(rate("detection_filter:track by_dst,count 5,seconds 60", 65) == 55); /* starts over */
    CHECK(rate("detection_filter:track by_src, count 5, seconds 5", 100) == 0);
    CHECK(rate("threshold:type limit, track by_src, count 2, seconds 10", 20) == 4);
    CHECK(rate("threshold:type threshold, track by_src, count 5, seconds 60", 21) == 4);
    CHECK(rate("threshold:type both, track by_dst, count 5, seconds 60", 61) == 1);

    /* Faked addresses do not push out one that matched often. */
    RuleSet *set = read_one("alert tcp any any -> any any (detection_filter:track by_src, count 5, seconds 60; sid:1;)");
    PacketInfo p = packet(PROTO_TCP, "10.0.0.1", 1, "10.0.0.2", 22, 0), fake = p;
    for (int i = 0; i < 5; i++)
        CHECK(hit_count(set, &p, NULL, i) == 0);
    for (int i = 0; i < 100000; i++) {
        snprintf(fake.src, sizeof fake.src, "11.%d.%d.%d", i >> 16, i >> 8 & 255, i & 255);
        hit_count(set, &fake, NULL, 10 + i);
    }
    CHECK(hit_count(set, &p, NULL, 200000) == 1);
    rules_free(set);
}

static void problem(const char *text, const char *part)
{
    RuleSet *set = rules_read(text);
    bool ok = rules_count(set) == 0 && rules_problem_count(set) == 1 &&
              strstr(rules_problem(set, 0)->text, part);
    if (!ok)
        printf("FAIL %s\n     expected \"%s\", got \"%s\"\n", text, part,
               rules_problem_count(set) ? rules_problem(set, 0)->text : "no problem");
    failures += !ok;
    rules_free(set);
}
#define OPTION(text, part) problem("alert tcp any any -> any any (" text " sid:1;)", part)

static void test_problems(void)
{
    problem("drop tcp any any -> any any (sid:1;)", "only warns");
    problem("hello", "begin with alert");
    problem("alert http any any -> any any (sid:1;)", "tcp, udp, icmp or ip");
    problem("alert tcp any any -> any (sid:1;)", "port is missing");
    problem("alert tcp any any any any (sid:1;)", "-> or <>");
    problem("alert tcp any any <- any any (sid:1;)", "-> or <>");
    problem("alert icmp any any -> any 80 (sid:1;)", "Only tcp and udp");
    problem("alert tcp any any -> 10.0.0.256 any (sid:1;)", "not an address");
    problem("alert tcp any any -> 10.0.0.1/33 any (sid:1;)", "up to 32");
    problem("alert tcp any any -> $SERVERS any (sid:1;)", "ipvar SERVERS");
    problem("alert tcp any any -> any $HTTP_PORTS (sid:1;)", "portvar HTTP_PORTS");
    problem("alert tcp any any -> any 65536 (sid:1;)", "not a port");
    problem("alert tcp any any -> any 90:80 (sid:1;)", "not a port");
    problem("alert tcp any any -> any : (sid:1;)", "not a port");
    problem("alert tcp any any -> !any any (sid:1;)", "never match");
    problem("alert tcp any any -> [10.0.0.1 any (sid:1;)", "not closed");
    problem("alert tcp any any -> ![10.0.0.1,!10.0.0.2] any (sid:1;)", "\"!\"");
    problem("ipvar A [$A,$A]\nalert tcp $A any -> any any (sid:1;)", "too deeply");
    problem("ipvar A", "Write a variable");
    problem("alert tcp any any -> any any", "in ( )");
    problem("alert tcp any any -> any any (msg:\"x\";)", "sid:1000001;");
    problem("alert tcp any any -> any any (sid:1)", "end with ;");
    problem("alert tcp any any -> any any (msg:\"x; sid:1;)", "not closed");
    OPTION("pcre:\"/x/\";", "\"pcre\" is not supported");
    OPTION("content:\"x\"; http_uri;", "\"http_uri\" is not supported");
    OPTION("content:\"x\",http_uri;", "\"http_uri\" after content");
    OPTION("content:x;", "double quotes");
    OPTION("content:\"\";", "empty");
    OPTION("content;", "double quotes");
    OPTION("content:\"|4|\";", "hex digits");
    OPTION("content:\"|41\";", "not closed");
    OPTION("content:\"a\\n\";", "can only come before");
    OPTION("nocase;", "after a content");
    OPTION("content:\"abc\"; depth:2;", "smaller");
    OPTION("content:\"abc\"; offset:2; within:5;", "combine");
    OPTION("content:\"abc\"; offset;", "needs a number");
    OPTION("flags:X;", "flags");
    OPTION("flags;", "flags needs");
    OPTION("itype:8;", "icmp rules");
    OPTION("flow:to_server,no_stream;", "no_stream");
    OPTION("flow;", "needs a value");
    OPTION("dsize:5<>6;", "Nothing lies");
    OPTION("dsize:x;", "needs a number");
    OPTION("dsize;", "needs a number");
    OPTION("detection_filter:track by_src, count 5;", "must look like");
    OPTION("detection_filter:track by_rule, count 5, seconds 5;", "by_rule");
    OPTION("threshold;", "must look like");
    OPTION("sid:2;", "twice");

    RuleSet *set = rules_read("alert tcp any any -> any any (sid:1000005;)\n"
                              "alert tcp any any -> any any (sid:1000005;)\n");
    CHECK(rules_count(set) == 1 && rules_problem_count(set) == 1);
    CHECK(rules_next_sid(set) == 1000006 && !strcmp(rules_filter(set), "tcp"));
    rules_free(set);
    set = rules_read("");
    CHECK(rules_count(set) == 0 && rules_problem_count(set) == 0 && !*rules_filter(set));
    rules_free(set);
    set = rules_read("alert udp any any -> any any (sid:1;)\nalert icmp any any -> any any (sid:2;)");
    CHECK(!strcmp(rules_filter(set), "udp or icmp or icmp6"));
    rules_free(set);
}

/* Damaged rules must neither crash nor hang, and the limits must hold. */
static void test_damage(void)
{
    static const char good[] =
        "ipvar NET [10.0.0.0/8,!10.0.0.1]\n"
        "alert tcp $NET [1:5,!3] <> !$HOME_NET any (msg:\"a\\\"b\"; flow:to_server,established; "
        "flags:+SA,CE; content:!\"|41 42|c\"; nocase; offset:3; depth:9; content:\"xy\",within 5,"
        "distance -3; dsize:1<=>9; threshold:type both, track by_src, count 5, seconds 9; sid:12;)\\\n"
        "\nalert icmp any any -> any any (itype:>3; icode:!2; sid:13;)\n";
    RuleSet *set = rules_read(good);
    CHECK(rules_count(set) == 1 || rules_count(set) == 2);
    rules_free(set);
    PacketInfo p = packet(PROTO_TCP, "10.0.0.2", 2, "8.8.8.8", 80, 8);
    for (int round = 0; round < 30000; round++) {
        char *text = strdup(good);
        size_t n = strlen(text);
        for (int i = rand() % 4; i >= 0; i--)
            text[(size_t)rand() % n] = rand() % 3 ? good[(size_t)rand() % n] : (char)(1 + rand() % 255);
        if (rand() % 4 == 0)
            text[(size_t)rand() % n] = '\0';
        set = rules_read(text);
        hit_count(set, &p, "ABcxy123", round);
        rules_free(set);
        free(text);
    }

    size_t size = 60 * (RULES_MAX + 200);
    char *many = malloc(size), *at = many;
    for (int i = 1; i <= RULES_MAX + 1; i++)
        at += snprintf(at, size - (size_t)(at - many), "alert tcp any any -> any any (sid:%d;)\n", i);
    set = rules_read(many);
    CHECK(rules_count(set) == RULES_MAX && rules_problem_count(set) == 1);
    CHECK(hit_count(set, &p, "ABcxy123", 0) == RULES_MAX);
    rules_free(set);
    free(many);

    /* A packet made to be slow: every place matches every content but the last. */
    static uint8_t big[65535];
    char text[2000] = "alert tcp any any -> any any (";
    for (int i = 0; i < 15; i++)
        strcat(text, "content:\"aaaaaaaa\"; distance:-20; ");
    strcat(text, "content:\"aab\"; within:3; sid:1;)");
    memset(big, 'a', sizeof big);
    big[0] = 'b';
    memcpy(big + sizeof big - 2, "bb", 2);
    set = read_one(text);
    p.payload_length = sizeof big;
    CHECK(hit_count(set, &p, big, 0) == 1);
    rules_free(set);
}

/* What ends up in the list of alerts */
static void test_alerts(void)
{
    AttackWatch *w = attack_watch_new();
    char text[512], filter[ATTACK_FILTER_LEN];
    attack_watch_filter(w, filter);
    size_t plain = strlen(filter);
    attack_watch_set_rules(w, rules_read("alert tcp any any -> any 23 (msg:\"Telnet \xE2\x82\xAC\"; sid:1000001;)"));
    attack_watch_filter(w, filter);
    CHECK(!strcmp(filter + plain, " or tcp"));

    PacketInfo p = packet(PROTO_TCP, "10.0.0.66", 5, "10.0.0.1", 23, 0);
    p.tcp_flags = TCP_SYN;
    for (int i = 0; i < 3; i++)
        attack_watch_packet(w, &p, NULL, (struct timeval){1000 + i, 0});
    CHECK(attack_watch_count(w) == 1);
    const Alert *a = attack_watch_alert(w, 0);
    CHECK(a->kind == ALERT_RULE && a->count == 3 && a->rule.sid == 1000001);
    alert_title(a, text, sizeof text);
    CHECK(!strcmp(text, "Telnet \xE2\x82\xAC"));
    alert_detail(a, text, sizeof text);
    CHECK(!strcmp(text, "From 10.0.0.66 to 10.0.0.1 port 23, over TCP. Your rule 1000001 matched 3 times."));

    attack_watch_packet(w, &p, NULL, (struct timeval){1002 + ALERT_QUIET_SECONDS + 1, 0});
    CHECK(attack_watch_count(w) == 2);

    /* Faked senders end up in one alert, so the earlier ones stay in the list. */
    for (int i = 0; i < 100000; i++) {
        snprintf(p.src, sizeof p.src, "11.%d.%d.%d", i >> 16, i >> 8 & 255, i & 255);
        attack_watch_packet(w, &p, NULL, (struct timeval){1100 + i / 1000, i % 1000 * 1000});
    }
    CHECK(attack_watch_count(w) == 2 + RULE_PAIRS + 1 + 1); /* and the built-in flood alert */
    for (size_t i = 0; i < attack_watch_count(w); i++) {
        a = attack_watch_alert(w, i);
        if (a->kind != ALERT_RULE || a->source[0])
            continue;
        CHECK(a->count == 100000 - RULE_PAIRS);
        alert_detail(a, text, sizeof text);
        CHECK(!strcmp(text, "Between many other addresses, which may be faked, to port 23. "
                            "Your rule 1000001 matched 99990 times."));
    }
    attack_watch_set_rules(w, NULL);
    attack_watch_packet(w, &p, NULL, (struct timeval){2000, 0});
    attack_watch_free(w);
}

int main(void)
{
    test_sides();
    test_options();
    test_contents();
    test_random_contents();
    test_flow();
    test_rates();
    test_problems();
    test_damage();
    test_alerts();
    if (!failures)
        puts("rules: all tests passed");
    return failures != 0;
}
