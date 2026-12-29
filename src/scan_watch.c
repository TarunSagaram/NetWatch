#include "scan_watch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct ScanWatch {
    char target[ADDR_LEN];
    uint16_t first, last;
    unsigned counts[VERDICT_COUNT];
    PortStory *stories; /* one per port from first to last; port is 0 until probed */
};

ScanWatch *scan_watch_new(const char *target, uint16_t first_port, uint16_t last_port)
{
    if (first_port == 0 || first_port > last_port)
        return NULL;
    ScanWatch *w = calloc(1, sizeof *w);
    if (!w)
        return NULL;
    w->stories = calloc((size_t)(last_port - first_port) + 1, sizeof *w->stories);
    if (!w->stories) {
        free(w);
        return NULL;
    }
    snprintf(w->target, sizeof w->target, "%s", target);
    w->first = first_port;
    w->last = last_port;
    return w;
}

void scan_watch_free(ScanWatch *w)
{
    if (!w)
        return;
    free(w->stories);
    free(w);
}

static PortStory *slot(const ScanWatch *w, uint16_t port)
{
    return port >= w->first && port <= w->last ? &w->stories[port - w->first] : NULL;
}

/* Only a port we have seen a probe for, and only that probe's connection. */
static PortStory *probed(const ScanWatch *w, uint16_t port, uint16_t probe_port)
{
    PortStory *s = slot(w, port);
    return s && s->port && s->probe_port == probe_port ? s : NULL;
}

static void set_verdict(ScanWatch *w, PortStory *s, Verdict verdict)
{
    w->counts[s->verdict]--;
    w->counts[verdict]++;
    s->verdict = verdict;
}

static bool add_step(PortStory *s, bool from_target, const char *name)
{
    if (s->step_count == WATCH_STEPS)
        return false;
    if (s->step_count) {
        int last = s->step_count - 1;
        if (s->steps[last].from_target == from_target && !strcmp(s->steps[last].name, name))
            return false;
    }
    s->steps[s->step_count].from_target = from_target;
    s->steps[s->step_count].name = name;
    s->step_count++;
    return true;
}

static void note_reply(PortStory *s, struct timeval time)
{
    if (s->reply_ms < 0)
        s->reply_ms = (double)(time.tv_sec - s->sent.tv_sec) * 1000.0 +
                      (double)(time.tv_usec - s->sent.tv_usec) / 1000.0;
}

static const char *step_name(uint8_t flags)
{
    bool ack = flags & TCP_ACK;
    if (flags & TCP_RST)
        return ack ? "RST-ACK" : "RST";
    if (flags & TCP_SYN)
        return ack ? "SYN-ACK" : "SYN";
    if (flags & TCP_FIN)
        return ack ? "FIN-ACK" : "FIN";
    if (flags & TCP_PSH)
        return "data";
    return "ACK";
}

uint16_t scan_watch_packet(ScanWatch *w, const PacketInfo *info, struct timeval time)
{
    if (info->rejected_port && !strcmp(info->rejected_addr, w->target)) {
        PortStory *s = probed(w, info->rejected_port, info->rejected_src_port);
        if (!s)
            return 0;
        if (s->verdict == VERDICT_WAITING || s->verdict == VERDICT_SILENT)
            set_verdict(w, s, VERDICT_REJECTED);
        note_reply(s, time);
        add_step(s, true, "ICMP unreachable");
        return s->port;
    }
    if (info->protocol != PROTO_TCP || !info->has_ports)
        return 0;

    bool syn = info->tcp_flags & TCP_SYN, ack = info->tcp_flags & TCP_ACK;

    if (syn && !ack && !strcmp(info->dst, w->target)) {
        PortStory *s = slot(w, info->dst_port);
        if (!s)
            return 0;
        if (s->port && s->probe_port == info->src_port)
            return 0; /* the same SYN sent again */
        if (s->port && s->verdict != VERDICT_WAITING)
            return 0; /* a later connection, e.g. to read a banner */
        if (!s->port) {
            s->port = info->dst_port;
            s->verdict = VERDICT_WAITING;
            s->reply_ms = -1;
            w->counts[VERDICT_WAITING]++;
        }
        s->probe_port = info->src_port;
        s->sent = time;
        add_step(s, false, "SYN");
        /* Scanning ourselves, the system can pick the target port as our own
         * port too. The socket then connects to itself: nothing listens there. */
        if (info->src_port == info->dst_port && !strcmp(info->src, info->dst)) {
            set_verdict(w, s, VERDICT_CLOSED);
            add_step(s, false, "connected to itself");
        }
        return s->port;
    }

    /* When a machine scans itself both addresses match, so the pair of port
     * numbers is what tells a reply from one of our own packets. */
    PortStory *s;
    bool from_target = false;
    if (!strcmp(info->src, w->target) && (s = probed(w, info->src_port, info->dst_port)))
        from_target = true;
    else if (strcmp(info->dst, w->target) || !(s = probed(w, info->dst_port, info->src_port)))
        return 0;

    if (info->src_port == info->dst_port && !strcmp(info->src, info->dst))
        return 0; /* a self-connection, settled above */
    if (from_target) {
        note_reply(s, time);
        if (s->verdict == VERDICT_WAITING || s->verdict == VERDICT_SILENT) {
            if (syn && ack)
                set_verdict(w, s, VERDICT_OPEN);
            else if (info->tcp_flags & TCP_RST)
                set_verdict(w, s, VERDICT_CLOSED);
        }
    }
    return add_step(s, from_target, step_name(info->tcp_flags)) ? s->port : 0;
}

void scan_watch_finish(ScanWatch *w)
{
    for (size_t i = 0; i <= (size_t)(w->last - w->first); i++)
        if (w->stories[i].port && w->stories[i].verdict == VERDICT_WAITING)
            set_verdict(w, &w->stories[i], VERDICT_SILENT);
}

const PortStory *scan_watch_port(const ScanWatch *w, uint16_t port)
{
    const PortStory *s = slot(w, port);
    return s && s->port ? s : NULL;
}

const unsigned *scan_watch_counts(const ScanWatch *w)
{
    return w->counts;
}

const char *verdict_name(Verdict verdict)
{
    switch (verdict) {
    case VERDICT_WAITING: return "Waiting";
    case VERDICT_OPEN: return "Open";
    case VERDICT_CLOSED: return "Closed";
    case VERDICT_REJECTED: return "Rejected";
    case VERDICT_SILENT: return "No reply";
    }
    return "";
}

void port_story_exchange(const PortStory *s, char *text, size_t size)
{
    size_t used = 0;

    text[0] = '\0';
    for (int i = 0; i < s->step_count && used < size; i++) {
        int n = snprintf(text + used, size - used, "%s%s %s", i ? "  " : "",
                         s->steps[i].from_target ? "\xE2\x86\x90" : "\xE2\x86\x92",
                         s->steps[i].name);
        if (n < 0)
            break;
        used += (size_t)n;
    }
}

bool scan_watch_filter(const char *target, uint16_t first_port, uint16_t last_port, char *text,
                       size_t size)
{
    int n = snprintf(text, size, "(host %s and tcp portrange %u-%u) or icmp or icmp6", target,
                     first_port, last_port);
    return n > 0 && (size_t)n < size;
}
