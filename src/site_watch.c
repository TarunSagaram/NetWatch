#include "site_watch.h"

#include <stdlib.h>
#include <string.h>

#define DNS_PORT 53
#define HTTPS_PORT 443
#define MAX_FLOWS 256
#define MAX_HELLO (16 * 1024 + 5) /* the largest TLS record */
/* One visit asks for several address types, sometimes through a local helper that
 * asks again, and may be repeated. Within this time they count as one lookup. */
#define SAME_LOOKUP_S 2

const char site_watch_filter[] = "port 53 or tcp dst port 443";

/* One HTTPS connection, from its first message on. That message often spans two
 * packets, so its start is kept until the rest is there. */
typedef struct {
    bool used, done;
    char src[ADDR_LEN], dst[ADDR_LEN];
    uint16_t src_port;
    uint32_t start; /* TCP sequence number of the first byte */
    uint8_t *data;  /* NULL when done */
    size_t length;
    unsigned long turn; /* when it was last used */
} Flow;

struct SiteWatch {
    Site sites[SITE_WATCH_MAX];
    size_t count;
    unsigned next_id, change;
    Flow flows[MAX_FLOWS];
    unsigned long turn;
};

SiteWatch *site_watch_new(void)
{
    SiteWatch *w = calloc(1, sizeof *w);
    if (w)
        w->next_id = 1;
    return w;
}

void site_watch_free(SiteWatch *w)
{
    if (!w)
        return;
    for (size_t i = 0; i < MAX_FLOWS; i++)
        free(w->flows[i].data);
    free(w);
}

void site_watch_clear(SiteWatch *w)
{
    w->count = 0;
    w->change++;
}

/* ---- Sites ---- */

static Site *find_site(SiteWatch *w, const char *name)
{
    for (size_t i = w->count; i > 0; i--)
        if (strcmp(w->sites[i - 1].name, name) == 0)
            return &w->sites[i - 1];
    return NULL;
}

static void drop_stalest(SiteWatch *w)
{
    size_t stalest = 0;
    for (size_t i = 1; i < w->count; i++)
        if (timercmp(&w->sites[i].last, &w->sites[stalest].last, <))
            stalest = i;
    w->count--;
    memmove(&w->sites[stalest], &w->sites[stalest + 1],
            (w->count - stalest) * sizeof w->sites[0]);
}

static Site *find_or_add_site(SiteWatch *w, const char *name)
{
    Site *site = find_site(w, name);
    if (site)
        return site;
    if (w->count == SITE_WATCH_MAX)
        drop_stalest(w);
    site = &w->sites[w->count++];
    memset(site, 0, sizeof *site);
    site->id = w->next_id++;
    memcpy(site->name, name, strlen(name) + 1);
    return site;
}

static void touch(SiteWatch *w, Site *site, struct timeval time)
{
    site->last = time;
    site->change = ++w->change;
}

/* ---- DNS ---- */

static bool is_reverse(const char *name)
{
    size_t n = strlen(name);
    return n >= 5 && strcmp(name + n - 5, ".arpa") == 0;
}

static void on_dns(SiteWatch *w, const uint8_t *data, size_t length, struct timeval time)
{
    DnsMessage message;

    if (!dns_read(data, length, &message) || is_reverse(message.name))
        return;
    if (message.reply) {
        Site *site = find_site(w, message.name);
        if (!site)
            return;
        if (message.address[0])
            memcpy(site->address, message.address, sizeof site->address);
        site->missing = message.missing;
        site->change = ++w->change;
        return;
    }
    Site *site = find_or_add_site(w, message.name);
    if (site->lookups == 0 || labs((long)(time.tv_sec - site->last.tv_sec)) > SAME_LOOKUP_S)
        site->lookups++;
    touch(w, site, time);
}

/* ---- HTTPS ---- */

static Flow *find_flow(SiteWatch *w, const PacketInfo *info)
{
    for (size_t i = 0; i < MAX_FLOWS; i++) {
        Flow *f = &w->flows[i];
        if (f->used && f->src_port == info->src_port && strcmp(f->src, info->src) == 0 &&
            strcmp(f->dst, info->dst) == 0)
            return f;
    }
    return NULL;
}

static Flow *oldest_flow(SiteWatch *w)
{
    Flow *oldest = &w->flows[0];
    for (size_t i = 1; i < MAX_FLOWS; i++)
        if (w->flows[i].turn < oldest->turn)
            oldest = &w->flows[i];
    return oldest;
}

static void finish(SiteWatch *w, Flow *f, HelloResult result, const char *name,
                   struct timeval time)
{
    free(f->data);
    f->data = NULL;
    f->done = true;
    if (result != HELLO_NAMED)
        return;
    Site *site = find_or_add_site(w, name);
    memcpy(site->address, f->dst, sizeof site->address);
    site->missing = false;
    site->connections++;
    touch(w, site, time);
}

static void on_https(SiteWatch *w, const PacketInfo *info, const uint8_t *data, size_t length,
                     struct timeval time)
{
    char name[SITE_NAME_LEN];
    Flow *f = find_flow(w, info);
    /* Wraps around like TCP's own numbers, so an earlier byte gives a huge value. */
    uint32_t offset = f ? info->tcp_seq - f->start : 0;

    if (f && offset <= UINT16_MAX) {
        f->turn = ++w->turn;
        /* A gap means that a packet was missed or is late. */
        if (f->done || offset > f->length || offset + length <= f->length)
            return;
        size_t known = f->length - offset, fresh = length - known;
        if (fresh > MAX_HELLO - f->length)
            fresh = MAX_HELLO - f->length;
        memcpy(f->data + f->length, data + known, fresh);
        f->length += fresh;
        HelloResult result = hello_read(f->data, f->length, name);
        if (result != HELLO_MORE || f->length == MAX_HELLO)
            finish(w, f, result, name, time);
        return;
    }

    HelloResult result = hello_read(data, length, name);
    if (result == HELLO_NONE)
        return;
    if (!f)
        f = oldest_flow(w);
    free(f->data);
    memset(f, 0, sizeof *f);
    f->used = true;
    f->turn = ++w->turn;
    memcpy(f->src, info->src, sizeof f->src);
    memcpy(f->dst, info->dst, sizeof f->dst);
    f->src_port = info->src_port;
    f->start = info->tcp_seq;
    if (result == HELLO_MORE && length < MAX_HELLO && (f->data = malloc(MAX_HELLO))) {
        memcpy(f->data, data, length);
        f->length = length;
    } else {
        finish(w, f, result, name, time);
    }
}

void site_watch_packet(SiteWatch *w, const PacketInfo *info, const uint8_t *data,
                       struct timeval time)
{
    const uint8_t *payload = data + info->payload_offset;
    size_t length = info->payload_length;

    if (!info->has_ports || length == 0)
        return;
    if (info->src_port == DNS_PORT || info->dst_port == DNS_PORT) {
        if (info->protocol == PROTO_UDP)
            on_dns(w, payload, length, time);
        else if (length > 2) /* over TCP, the message's size comes first */
            on_dns(w, payload + 2, length - 2, time);
    } else if (info->protocol == PROTO_TCP && info->dst_port == HTTPS_PORT) {
        on_https(w, info, payload, length, time);
    }
}

/* ---- Reading the list ---- */

size_t site_watch_count(const SiteWatch *w)
{
    return w->count;
}

const Site *site_watch_site(const SiteWatch *w, size_t index)
{
    return &w->sites[index];
}

unsigned site_watch_change(const SiteWatch *w)
{
    return w->change;
}
