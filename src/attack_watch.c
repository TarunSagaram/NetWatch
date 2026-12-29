#include "attack_watch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Both tables are split into small buckets. A new entry replaces the least
 * suspicious one in its bucket, so a flood of throwaway addresses cannot push
 * out a scan that is under way. */
#define WAYS 8
#define SCAN_BUCKETS 512
#define FLOOD_BUCKETS 64
#define SECOND INT64_C(1000000)
#define REORDERED (SECOND / 10) /* packets from different interfaces can swap places */

/* One address probing one machine. */
typedef struct {
    char source[ADDR_LEN], target[ADDR_LEN];
    struct {
        uint16_t port;
        int64_t time;
    } recent[SCAN_PORTS]; /* the latest different ports */
    int used;
    int64_t last;
} Prober;

/* One service receiving connection attempts. */
typedef struct {
    char target[ADDR_LEN], first_source[ADDR_LEN];
    uint16_t port;
    unsigned per_second[FLOOD_SECONDS];
    int64_t second; /* the one that per_second[second % FLOOD_SECONDS] counts */
    unsigned sum;
    unsigned uncounted; /* attempts not yet added to an alert */
    uint32_t sources[FLOOD_SOURCES]; /* hashes */
    unsigned source_count;
} Service;

typedef struct {
    Alert alert;
    int64_t last;   /* like alert.last, but on the watch's own clock */
    uint8_t *ports; /* scan only: one bit per port already counted */
} Entry;

struct AttackWatch {
    Prober probers[SCAN_BUCKETS][WAYS];
    Service services[FLOOD_BUCKETS][WAYS];
    RuleSet *rules; /* may be NULL */
    SearchCheck is_search; /* may be NULL */
    void *search_user;
    Entry entries[ALERT_MAX];
    size_t count;
    unsigned next_id;
    uint32_t seed;

    /* The system clock can be corrected at any time, and virtual machines do it
     * often. All decisions use a clock that never runs backwards; only the times
     * shown to the user are the system's. */
    int64_t now, wall;

    char router[ADDR_LEN];
    uint8_t router_mac[MAC_LEN];
    bool router_known;
};

/* Ordinary TCP packets, those with ACK but not SYN, are most of the traffic and
 * say nothing about attacks. tcp[] only works for IPv4, hence the ip6 part. */
static const char attack_filter[] =
    "arp or (tcp and tcp[13] & 0x12 != 0x10) or "
    "(ip6 and not udp and not icmp6 and (ip6[6] != 6 or ip6[53] & 0x12 != 0x10))";

void attack_watch_filter(const AttackWatch *w, char text[ATTACK_FILTER_LEN])
{
    const char *more = w->rules ? rules_filter(w->rules) : "";
    snprintf(text, ATTACK_FILTER_LEN, "%s%s%s", attack_filter, *more ? " or " : "", more);
}

AttackWatch *attack_watch_new(void)
{
    AttackWatch *w = calloc(1, sizeof *w);
    if (!w)
        return NULL;
    /* Makes it hard to pick addresses that all land in one bucket. */
    struct timeval now;
    gettimeofday(&now, NULL);
    w->seed = (uint32_t)now.tv_usec * 2654435761u ^ (uint32_t)((uintptr_t)w >> 4);
    return w;
}

void attack_watch_clear(AttackWatch *w)
{
    for (size_t i = 0; i < w->count; i++)
        free(w->entries[i].ports);
    w->count = 0;
}

void attack_watch_free(AttackWatch *w)
{
    if (!w)
        return;
    attack_watch_clear(w);
    rules_free(w->rules);
    free(w);
}

void attack_watch_set_rules(AttackWatch *w, RuleSet *rules)
{
    rules_free(w->rules);
    w->rules = rules;
}

void attack_watch_set_search(AttackWatch *w, SearchCheck check, void *user)
{
    w->is_search = check;
    w->search_user = user;
}

static uint32_t hash(uint32_t h, const char *text)
{
    while (*text)
        h = (h ^ (uint8_t)*text++) * 16777619u;
    h ^= h >> 15;
    h *= 2246822519u;
    return h ^ h >> 13;
}

/* ---- Alerts ---- */

static struct timeval to_timeval(int64_t time)
{
    return (struct timeval){.tv_sec = (time_t)(time / SECOND),
                            .tv_usec = (long)(time % SECOND)};
}

static int64_t to_time(struct timeval time)
{
    return (int64_t)time.tv_sec * SECOND + time.tv_usec;
}

static bool active(const AttackWatch *w, const Entry *e)
{
    return w->now - e->last <= ALERT_QUIET_SECONDS * SECOND;
}

static void touch(AttackWatch *w, Entry *e)
{
    e->last = w->now;
    e->alert.last = to_timeval(w->wall);
}

/* The newest alert is the likeliest match, so look from the end. */
static Entry *find_scan(AttackWatch *w, const char *source, const char *target)
{
    for (size_t i = w->count; i-- > 0;) {
        const Alert *a = &w->entries[i].alert;
        if (a->kind == ALERT_SCAN && active(w, &w->entries[i]) && !strcmp(a->source, source) &&
            !strcmp(a->target, target))
            return &w->entries[i];
    }
    return NULL;
}

static Entry *find_flood(AttackWatch *w, const char *target, uint16_t port)
{
    for (size_t i = w->count; i-- > 0;) {
        const Alert *a = &w->entries[i].alert;
        if (a->kind == ALERT_FLOOD && a->port == port && active(w, &w->entries[i]) && !strcmp(a->target, target))
            return &w->entries[i];
    }
    return NULL;
}

static Entry *find_router(AttackWatch *w, const uint8_t *mac)
{
    for (size_t i = w->count; i-- > 0;) {
        const Alert *a = &w->entries[i].alert;
        if (a->kind == ALERT_ROUTER && active(w, &w->entries[i]) && !memcmp(a->claimed_mac, mac, MAC_LEN) &&
            !strcmp(a->target, w->router))
            return &w->entries[i];
    }
    return NULL;
}

static Entry *add_alert(AttackWatch *w, AlertKind kind, const char *source, const char *target)
{
    if (w->count == ALERT_MAX) {
        free(w->entries[0].ports);
        w->count--;
        memmove(w->entries, w->entries + 1, w->count * sizeof w->entries[0]);
    }
    Entry *e = &w->entries[w->count++];
    memset(e, 0, sizeof *e);
    e->alert.id = ++w->next_id;
    e->alert.kind = kind;
    snprintf(e->alert.source, sizeof e->alert.source, "%s", source);
    snprintf(e->alert.target, sizeof e->alert.target, "%s", target);
    touch(w, e);
    e->alert.first = e->alert.last;
    return e;
}

/* ---- Port scans ---- */

static Prober *find_prober(AttackWatch *w, const char *source, const char *target)
{
    Prober *bucket = w->probers[hash(hash(w->seed, source), target) % SCAN_BUCKETS];
    Prober *worst = NULL;
    int worst_ports = 0;

    for (int i = 0; i < WAYS; i++) {
        Prober *p = &bucket[i];
        if (!strcmp(p->source, source) && !strcmp(p->target, target))
            return p;
        int ports = w->now - p->last > SCAN_SECONDS * SECOND ? 0 : p->used;
        if (!worst || ports < worst_ports || (ports == worst_ports && p->last < worst->last)) {
            worst = p;
            worst_ports = ports;
        }
    }
    memset(worst, 0, sizeof *worst);
    snprintf(worst->source, sizeof worst->source, "%s", source);
    snprintf(worst->target, sizeof worst->target, "%s", target);
    return worst;
}

static void count_port(AttackWatch *w, Entry *e, uint16_t port)
{
    if (!e->ports && !(e->ports = calloc(65536 / 8, 1)))
        return;
    uint8_t bit = (uint8_t)(1u << (port % 8));
    if (e->ports[port / 8] & bit)
        return;
    e->ports[port / 8] |= bit;
    e->alert.count++;
    touch(w, e);
}

static void watch_ports(AttackWatch *w, const PacketInfo *info)
{
    Prober *p = find_prober(w, info->src, info->dst);
    int oldest = 0, at = -1;

    p->last = w->now;
    for (int i = 0; i < p->used; i++) {
        if (p->recent[i].port == info->dst_port)
            at = i;
        if (p->recent[i].time < p->recent[oldest].time)
            oldest = i;
    }
    if (at < 0)
        at = p->used < SCAN_PORTS ? p->used++ : oldest;
    p->recent[at].port = info->dst_port;
    p->recent[at].time = w->now;

    int fresh = 0;
    for (int i = 0; i < p->used; i++)
        fresh += w->now - p->recent[i].time <= SCAN_SECONDS * SECOND;
    if (fresh < SCAN_PORTS)
        return;

    Entry *e = find_scan(w, info->src, info->dst);
    bool is_new = !e;
    int64_t first = w->now;
    if (is_new)
        e = add_alert(w, ALERT_SCAN, info->src, info->dst);
    for (int i = 0; i < p->used; i++) {
        count_port(w, e, p->recent[i].port);
        if (p->recent[i].time < first)
            first = p->recent[i].time;
    }
    if (is_new)
        e->alert.first = to_timeval(w->wall - (w->now - first));
}

/* ---- Floods ---- */

/* Drops the seconds that have left the window. */
static void advance(Service *s, int64_t second)
{
    if (second - s->second >= FLOOD_SECONDS) {
        memset(s->per_second, 0, sizeof s->per_second);
        s->sum = 0;
        s->second = second;
    }
    while (s->second < second) {
        s->second++;
        s->sum -= s->per_second[s->second % FLOOD_SECONDS];
        s->per_second[s->second % FLOOD_SECONDS] = 0;
    }
    /* Forget the senders of calm times, or a flood would be blamed on them. */
    if (s->sum < FLOOD_CONNECTIONS / 10)
        s->source_count = s->uncounted = 0;
}

static Service *find_service(AttackWatch *w, const char *target, uint16_t port, int64_t second)
{
    Service *bucket = w->services[hash(w->seed + port, target) % FLOOD_BUCKETS];
    Service *worst = NULL;

    for (int i = 0; i < WAYS; i++) {
        Service *s = &bucket[i];
        advance(s, second);
        if (s->port == port && !strcmp(s->target, target))
            return s;
        if (!worst || s->sum < worst->sum)
            worst = s;
    }
    memset(worst, 0, sizeof *worst);
    snprintf(worst->target, sizeof worst->target, "%s", target);
    worst->port = port;
    worst->second = second;
    return worst;
}

static void count_source(AttackWatch *w, Service *s, const char *source)
{
    uint32_t h = hash(w->seed, source);
    if (s->source_count == 0)
        snprintf(s->first_source, sizeof s->first_source, "%s", source);
    if (s->source_count == FLOOD_SOURCES)
        return;
    for (unsigned i = 0; i < s->source_count; i++)
        if (s->sources[i] == h)
            return;
    s->sources[s->source_count++] = h;
}

static void watch_flood(AttackWatch *w, const PacketInfo *info)
{
    int64_t second = w->now / SECOND;
    Service *s = find_service(w, info->dst, info->dst_port, second);

    s->per_second[second % FLOOD_SECONDS]++;
    s->sum++;
    s->uncounted++;
    count_source(w, s, info->src);
    if (s->sum < FLOOD_CONNECTIONS)
        return;

    Entry *e = find_flood(w, info->dst, info->dst_port);
    if (!e) {
        e = add_alert(w, ALERT_FLOOD, s->first_source, info->dst);
        e->alert.port = info->dst_port;
        s->uncounted = s->sum;
    }
    e->alert.count += s->uncounted;
    s->uncounted = 0;
    touch(w, e);
    if (s->source_count > e->alert.sources)
        e->alert.sources = s->source_count;
}

/* ---- The router's identity ---- */

void attack_watch_set_router(AttackWatch *w, const char *address, const uint8_t *mac)
{
    snprintf(w->router, sizeof w->router, "%s", address ? address : "");
    w->router_known = mac != NULL;
    if (mac)
        memcpy(w->router_mac, mac, MAC_LEN);
}

/* Requests teach other machines the sender's address just as replies do, so a
 * false claim can come in either. */
static void watch_router(AttackWatch *w, const PacketInfo *info)
{
    if (!info->has_arp_mac || !w->router[0] || strcmp(info->src, w->router))
        return;
    if (!w->router_known) {
        memcpy(w->router_mac, info->arp_mac, MAC_LEN);
        w->router_known = true;
        return;
    }
    if (!memcmp(w->router_mac, info->arp_mac, MAC_LEN))
        return;

    Entry *e = find_router(w, info->arp_mac);
    if (!e) {
        e = add_alert(w, ALERT_ROUTER, "", w->router);
        memcpy(e->alert.known_mac, w->router_mac, MAC_LEN);
        memcpy(e->alert.claimed_mac, info->arp_mac, MAC_LEN);
    }
    e->alert.count++;
    touch(w, e);
}

/* ---- The user's rules ---- */

typedef struct {
    AttackWatch *watch;
    const uint8_t *data;
} RuleContext;

/* Repeats between the same two addresses add to one alert. When a rule matches for
 * many addresses, which a sender can fake, the later ones share a single alert, or
 * they would push all others out of the list. */
static void on_rule(const RuleName *rule, const PacketInfo *info, void *user)
{
    const RuleContext *context = user;
    AttackWatch *w = context->watch;
    bool by_search = w->is_search && w->is_search(info, context->data, w->search_user);
    Entry *same = NULL, *shared = NULL;
    int pairs = 0;

    for (size_t i = w->count; i-- > 0 && !same;) {
        Entry *e = &w->entries[i];
        const Alert *a = &e->alert;
        if (a->kind != ALERT_RULE || a->rule.sid != rule->sid || a->by_search != by_search ||
            !active(w, e) || strcmp(a->rule.message, rule->message))
            continue;
        pairs++;
        if (!a->source[0])
            shared = e;
        else if (!strcmp(a->source, info->src) && !strcmp(a->target, info->dst))
            same = e;
    }
    Entry *e = same ? same : shared;
    if (!e) {
        bool share = pairs >= RULE_PAIRS;
        e = add_alert(w, ALERT_RULE, share ? "" : info->src, share ? "" : info->dst);
        e->alert.rule = *rule;
        e->alert.by_search = by_search;
        e->alert.protocol = info->protocol;
        e->alert.port = info->dst_port;
    }
    if (e->alert.port != info->dst_port)
        e->alert.port = 0;
    if (e->alert.protocol != info->protocol)
        e->alert.protocol = PROTO_OTHER_IP;
    e->alert.count++;
    touch(w, e);
}

/* ---- Input and output ---- */

void attack_watch_packet(AttackWatch *w, const PacketInfo *info, const uint8_t *data,
                         struct timeval time)
{
    int64_t wall = to_time(time);
    if (wall > w->wall) {
        w->now += wall - w->wall;
        w->wall = wall;
    } else if (wall < w->wall - REORDERED) {
        w->wall = wall; /* the clock was set back; no telling how much time passed */
    }

    if (w->rules) {
        RuleContext context = {w, data};
        rules_packet(w->rules, info, data, w->now, on_rule, &context);
    }
    if (info->protocol == PROTO_ARP) {
        watch_router(w, info);
        return;
    }
    if (info->protocol != PROTO_TCP || !info->has_ports)
        return;

    uint8_t flags = info->tcp_flags;
    bool opening = (flags & TCP_SYN) && !(flags & (TCP_ACK | TCP_RST));
    /* Real connections never send these. Scanners do, to slip past firewalls. */
    bool stealth = flags == 0 || ((flags & TCP_FIN) && !(flags & (TCP_ACK | TCP_RST | TCP_SYN)));
    if (opening || stealth)
        watch_ports(w, info);
    if (opening)
        watch_flood(w, info);
}

size_t attack_watch_count(const AttackWatch *w)
{
    return w->count;
}

const Alert *attack_watch_alert(const AttackWatch *w, size_t index)
{
    return &w->entries[index].alert;
}

void alert_title(const Alert *a, char *text, size_t size)
{
    switch (a->kind) {
    case ALERT_SCAN:
        snprintf(text, size, "Port scan from %s", a->source);
        break;
    case ALERT_FLOOD:
        snprintf(text, size, "Connection flood on port %u", a->port);
        break;
    case ALERT_ROUTER:
        snprintf(text, size, "Another device claims to be your router");
        break;
    case ALERT_RULE:
        if (a->rule.message[0])
            snprintf(text, size, "%s", a->rule.message);
        else
            snprintf(text, size, "Your rule %u matched", (unsigned)a->rule.sid);
        break;
    }
}

static void mac_text(const uint8_t *mac, char text[18])
{
    snprintf(text, 18, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4],
             mac[5]);
}

void alert_detail(const Alert *a, char *text, size_t size)
{
    char known[18], claimed[18], port[16] = "", times[32] = "once";

    switch (a->kind) {
    case ALERT_SCAN:
        snprintf(text, size,
                 "It tried %lu different ports on %s, looking for a way in. If you do not know "
                 "this device, block it.", a->count, a->target);
        break;
    case ALERT_FLOOD:
        if (a->sources == 1)
            snprintf(text, size,
                     "%lu connection attempts to %s, all from %s. This can overload the service. "
                     "Block that address if you do not expect it.", a->count, a->target, a->source);
        else
            snprintf(text, size,
                     "%lu connection attempts to %s from %u%s addresses, which may be faked. This "
                     "can overload the service.", a->count, a->target, a->sources,
                     a->sources == FLOOD_SOURCES ? " or more" : "");
        break;
    case ALERT_ROUTER:
        mac_text(a->known_mac, known);
        mac_text(a->claimed_mac, claimed);
        snprintf(text, size,
                 "%s belonged to %s, but %s now claims it too. It may be reading your traffic. "
                 "Avoid signing in to anything on this network, unless you just replaced the "
                 "router.", a->target, known, claimed);
        break;
    case ALERT_RULE:
        if (a->port)
            snprintf(port, sizeof port, " port %u", a->port);
        if (a->count > 1)
            snprintf(times, sizeof times, "%lu times", a->count);
        if (a->source[0])
            snprintf(text, size, "From %s to %s%s, over %s. Your rule %u matched %s.", a->source,
                     a->target, port, protocol_name(a->protocol), (unsigned)a->rule.sid, times);
        else
            snprintf(text, size,
                     "Between %s%s%s. Your rule %u matched %s.",
                     a->by_search ? "this computer and many other addresses"
                                  : "many other addresses, which may be faked",
                     a->port ? ", to" : "", port, (unsigned)a->rule.sid, times);
        if (a->by_search) {
            size_t used = strlen(text);
            snprintf(text + used, size - used, " A search on the Map page set this off.");
        }
        break;
    }
}
