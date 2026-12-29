#include "net.h" /* first, because Windows needs its socket header early */

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture_system.h"

#define QUEUE_SIZE 8192
#define SNAP_LENGTH 65535
#define KERNEL_BUFFER (32 * 1024 * 1024) /* rides out the burst of a fast scan */
#define SHARED_BUFFER (8 * 1024 * 1024)  /* the same, for each of several sources */
#define READ_TIMEOUT_MS 100
#define REOPEN_MS 2000

/* One device that is read, each on its own thread. */
typedef struct {
    Capture *capture;
    pcap_t *pcap; /* NULL while the device is gone. Replaced only under the lock. */
    int link_type;
    pthread_t thread;
    unsigned long dropped; /* by devices that are closed now */
    char name[CAPTURE_NAME_LEN];
} Source;

struct Capture {
    Source sources[CAPTURE_MAX_SOURCES]; /* more than one only on Windows */
    int n, started;
    char *filter;
    CaptureHandler handler;
    void *user;
    atomic_bool stopping;

    pthread_mutex_t handling; /* held while the handler runs */
    struct timeval latest;

    pthread_mutex_t lock; /* guards everything below */
    int reading;
    CapturedPacket *queue;
    size_t head, count;
    CaptureStats stats;
    bool finished;
    char error[CAPTURE_ERROR_LEN];
};

/* Several threads may bring packets a little out of order. The handler is
 * promised one at a time, with times that don't run backwards. */
static void call_handler(Capture *c, CapturedPacket *packet)
{
    pthread_mutex_lock(&c->handling);
    if (c->n > 1) {
        if (timercmp(&packet->time, &c->latest, <) &&
            c->latest.tv_sec - packet->time.tv_sec < 2) /* or else the clock was set back */
            packet->time = c->latest;
        c->latest = packet->time;
    }
    c->handler(packet, c->user);
    pthread_mutex_unlock(&c->handling);
}

static void on_packet(u_char *user, const struct pcap_pkthdr *header, const u_char *data)
{
    Source *source = (Source *)user;
    Capture *c = source->capture;
    CapturedPacket packet;

    packet.time = header->ts;
    packet.wire_length = header->len;
    packet.raw_length = header->caplen < CAPTURE_RAW_BYTES ? header->caplen : CAPTURE_RAW_BYTES;
    memcpy(packet.raw, data, packet.raw_length);
    decode_packet(source->link_type, data, header->caplen, &packet.info);
    packet.data = c->handler ? data : NULL;

    pthread_mutex_lock(&c->lock);
    c->stats.captured++;
    if (c->handler) {
        /* handled below, without the lock */
    } else if (c->count == QUEUE_SIZE) {
        c->stats.dropped++;
    } else {
        c->queue[(c->head + c->count) % QUEUE_SIZE] = packet;
        c->count++;
    }
    pthread_mutex_unlock(&c->lock);
    if (c->handler)
        call_handler(c, &packet);
}

static CaptureResult open_device(const char *device, const char *filter, bool shared,
                                 pcap_t **out, char *error)
{
    char message[PCAP_ERRBUF_SIZE] = "";
    struct bpf_program program;
    pcap_t *pcap = pcap_create(device, message);

    *out = NULL;
    if (!pcap) {
        snprintf(error, CAPTURE_ERROR_LEN, "Could not open %s: %s", device, message);
        return CAPTURE_FAILED;
    }
    /* Like "any" on Linux, shared devices are not promiscuous. */
    int status = pcap_set_snaplen(pcap, SNAP_LENGTH);
    if (status == 0)
        status = pcap_set_promisc(pcap, !shared);
    if (status == 0)
        status = pcap_set_buffer_size(pcap, shared ? SHARED_BUFFER : KERNEL_BUFFER);
    if (status == 0)
        status = pcap_set_timeout(pcap, READ_TIMEOUT_MS);
    if (status == 0)
        status = pcap_activate(pcap);
    if (status < 0) {
        bool denied = status == PCAP_ERROR_PERM_DENIED ||
                      status == PCAP_ERROR_PROMISC_PERM_DENIED;
        if (denied)
            snprintf(error, CAPTURE_ERROR_LEN, "Capturing on %s needs administrator rights.", device);
        else
            snprintf(error, CAPTURE_ERROR_LEN, "Could not capture on %s: %s", device, pcap_geterr(pcap));
        pcap_close(pcap);
        return denied ? CAPTURE_NO_PERMISSION : CAPTURE_FAILED;
    }
    if (!decode_supports_link(pcap_datalink(pcap))) {
        snprintf(error, CAPTURE_ERROR_LEN, "%s uses a link type this app cannot read (%d).", device,
                 pcap_datalink(pcap));
        pcap_close(pcap);
        return CAPTURE_FAILED;
    }
    if (filter && *filter) {
        bool applied = false;
        if (pcap_compile(pcap, &program, filter, 1, PCAP_NETMASK_UNKNOWN) == 0) {
            applied = pcap_setfilter(pcap, &program) == 0;
            pcap_freecode(&program);
        }
        if (!applied) {
            snprintf(error, CAPTURE_ERROR_LEN, "That filter is not valid: %s", pcap_geterr(pcap));
            pcap_close(pcap);
            return CAPTURE_BAD_FILTER;
        }
    }
    *out = pcap;
    return CAPTURE_OK;
}

static unsigned long dropped_by_kernel(Source *source)
{
    struct pcap_stat kernel;
    if (source->pcap && pcap_stats(source->pcap, &kernel) == 0)
        return source->dropped + kernel.ps_drop;
    return source->dropped;
}

/* When one of several devices goes away, such as Wi-Fi during sleep, waits for it
 * to come back. Returns false if the capture is stopped first. */
static bool reopen(Source *source)
{
    Capture *c = source->capture;
    char ignored[CAPTURE_ERROR_LEN];
    pcap_t *pcap = NULL;

    pthread_mutex_lock(&c->lock);
    source->dropped = dropped_by_kernel(source);
    pcap_close(source->pcap);
    source->pcap = NULL;
    pthread_mutex_unlock(&c->lock);

    while (!pcap) {
        for (int ms = 0; ms < REOPEN_MS; ms += READ_TIMEOUT_MS) {
            if (atomic_load(&c->stopping))
                return false;
            net_sleep_ms(READ_TIMEOUT_MS);
        }
        open_device(source->name, c->filter, true, &pcap, ignored);
    }
    pthread_mutex_lock(&c->lock);
    source->pcap = pcap;
    source->link_type = pcap_datalink(pcap);
    pthread_mutex_unlock(&c->lock);
    return true;
}

static void *capture_thread(void *arg)
{
    Source *source = arg;
    Capture *c = source->capture;
    int result = 0;

    while (!atomic_load(&c->stopping)) {
        result = pcap_dispatch(source->pcap, -1, on_packet, (u_char *)source);
        if (result < 0 && (result != PCAP_ERROR || c->n == 1 || !reopen(source)))
            break;
    }

    pthread_mutex_lock(&c->lock);
    c->finished = --c->reading == 0;
    if (result == PCAP_ERROR && source->pcap)
        snprintf(c->error, sizeof c->error, "Capture stopped: %s", pcap_geterr(source->pcap));
    pthread_mutex_unlock(&c->lock);
    return NULL;
}

static CaptureResult open_sources(Capture *c, const char *device, char error[CAPTURE_ERROR_LEN])
{
    char names[CAPTURE_MAX_SOURCES][CAPTURE_NAME_LEN];
    size_t found = capture_names(device, names, CAPTURE_MAX_SOURCES);
    CaptureResult worst = CAPTURE_FAILED;

    for (size_t i = 0; i < found; i++) {
        char problem[CAPTURE_ERROR_LEN];
        Source *source = &c->sources[c->n];
        CaptureResult result = open_device(names[i], c->filter, found > 1, &source->pcap, problem);
        if (result == CAPTURE_OK) {
            source->capture = c;
            source->link_type = pcap_datalink(source->pcap);
            memcpy(source->name, names[i], sizeof source->name);
            c->n++;
            continue;
        }
        /* Of several devices, some can't be read. One is enough. */
        memcpy(error, problem, CAPTURE_ERROR_LEN);
        worst = result;
        if (result == CAPTURE_BAD_FILTER)
            return result;
    }
    if (c->n == 0)
        return worst;
    error[0] = '\0';
    return CAPTURE_OK;
}

void capture_stop(Capture *c)
{
    if (!c)
        return;
    atomic_store(&c->stopping, true);
    pthread_mutex_lock(&c->lock);
    for (int i = 0; i < c->started; i++)
        if (c->sources[i].pcap)
            pcap_breakloop(c->sources[i].pcap);
    pthread_mutex_unlock(&c->lock);
    for (int i = 0; i < c->started; i++)
        pthread_join(c->sources[i].thread, NULL);
    for (int i = 0; i < c->n; i++)
        if (c->sources[i].pcap)
            pcap_close(c->sources[i].pcap);
    pthread_mutex_destroy(&c->lock);
    pthread_mutex_destroy(&c->handling);
    free(c->filter);
    free(c->queue);
    free(c);
}

CaptureResult capture_start(const char *device, const char *filter, CaptureHandler handler,
                            void *user, Capture **out, char error[CAPTURE_ERROR_LEN])
{
    *out = NULL;
    error[0] = '\0';
    if (!capture_library_ready()) {
        snprintf(error, CAPTURE_ERROR_LEN, "Capturing needs Npcap, which is not installed.");
        return CAPTURE_NO_PERMISSION;
    }

    Capture *c = calloc(1, sizeof *c);
    if (!c) {
        snprintf(error, CAPTURE_ERROR_LEN, "Not enough memory to start capturing.");
        return CAPTURE_FAILED;
    }
    atomic_init(&c->stopping, false);
    pthread_mutex_init(&c->lock, NULL);
    pthread_mutex_init(&c->handling, NULL);
    c->handler = handler;
    c->user = user;
    c->queue = calloc(QUEUE_SIZE, sizeof *c->queue);
    c->filter = strdup(filter ? filter : "");
    if (!c->queue || !c->filter) {
        capture_stop(c);
        snprintf(error, CAPTURE_ERROR_LEN, "Not enough memory to start capturing.");
        return CAPTURE_FAILED;
    }

    CaptureResult result = open_sources(c, device, error);
    c->reading = c->n;
    while (result == CAPTURE_OK && c->started < c->n) {
        Source *source = &c->sources[c->started];
        if (pthread_create(&source->thread, NULL, capture_thread, source) == 0) {
            c->started++;
        } else {
            snprintf(error, CAPTURE_ERROR_LEN, "Could not start the capture thread.");
            result = CAPTURE_FAILED;
        }
    }
    if (result != CAPTURE_OK) {
        capture_stop(c);
        return result;
    }
    *out = c;
    return CAPTURE_OK;
}

size_t capture_drain(Capture *c, CapturedPacket *packets, size_t max)
{
    pthread_mutex_lock(&c->lock);
    size_t n = c->count < max ? c->count : max;
    for (size_t i = 0; i < n; i++)
        packets[i] = c->queue[(c->head + i) % QUEUE_SIZE];
    c->head = (c->head + n) % QUEUE_SIZE;
    c->count -= n;
    pthread_mutex_unlock(&c->lock);
    return n;
}

CaptureStats capture_stats(Capture *c)
{
    pthread_mutex_lock(&c->lock);
    CaptureStats stats = c->stats;
    for (int i = 0; i < c->n; i++)
        stats.dropped += dropped_by_kernel(&c->sources[i]);
    pthread_mutex_unlock(&c->lock);
    return stats;
}

bool capture_running(Capture *c, char error[CAPTURE_ERROR_LEN])
{
    pthread_mutex_lock(&c->lock);
    bool running = !c->finished;
    memcpy(error, c->error, CAPTURE_ERROR_LEN);
    pthread_mutex_unlock(&c->lock);
    return running;
}
