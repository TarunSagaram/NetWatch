#include "capture.h"

#include <pcap/pcap.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define QUEUE_SIZE 8192
#define SNAP_LENGTH 65535
#define KERNEL_BUFFER (32 * 1024 * 1024) /* rides out the burst of a fast scan */
#define READ_TIMEOUT_MS 100

struct Capture {
    pcap_t *pcap;
    int link_type;
    CaptureHandler handler;
    void *user;
    pthread_t thread;
    atomic_bool stopping;

    pthread_mutex_t lock; /* guards everything below */
    CapturedPacket *queue;
    size_t head, count;
    CaptureStats stats;
    bool finished;
    char error[CAPTURE_ERROR_LEN];
};

static void on_packet(u_char *user, const struct pcap_pkthdr *header, const u_char *data)
{
    Capture *c = (Capture *)user;
    CapturedPacket packet;

    packet.time = header->ts;
    packet.wire_length = header->len;
    packet.raw_length = header->caplen < CAPTURE_RAW_BYTES ? header->caplen : CAPTURE_RAW_BYTES;
    memcpy(packet.raw, data, packet.raw_length);
    decode_packet(c->link_type, data, header->caplen, &packet.info);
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
        c->handler(&packet, c->user);
}

static void *capture_thread(void *arg)
{
    Capture *c = arg;
    int result = 0;

    while (!atomic_load(&c->stopping) && result >= 0)
        result = pcap_dispatch(c->pcap, -1, on_packet, (u_char *)c);

    pthread_mutex_lock(&c->lock);
    c->finished = true;
    if (result == PCAP_ERROR)
        snprintf(c->error, sizeof c->error, "Capture stopped: %s", pcap_geterr(c->pcap));
    pthread_mutex_unlock(&c->lock);
    return NULL;
}

static CaptureResult open_device(const char *device, const char *filter, pcap_t **out, char *error)
{
    char message[PCAP_ERRBUF_SIZE] = "";
    struct bpf_program program;
    pcap_t *pcap = pcap_create(device, message);

    *out = NULL;
    if (!pcap) {
        snprintf(error, CAPTURE_ERROR_LEN, "Could not open %s: %s", device, message);
        return CAPTURE_FAILED;
    }
    pcap_set_snaplen(pcap, SNAP_LENGTH);
    pcap_set_promisc(pcap, 1);
    pcap_set_buffer_size(pcap, KERNEL_BUFFER);
    pcap_set_timeout(pcap, READ_TIMEOUT_MS);

    int status = pcap_activate(pcap);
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

static void capture_free(Capture *c)
{
    pcap_close(c->pcap);
    pthread_mutex_destroy(&c->lock);
    free(c->queue);
    free(c);
}

CaptureResult capture_start(const char *device, const char *filter, CaptureHandler handler,
                            void *user, Capture **out, char error[CAPTURE_ERROR_LEN])
{
    pcap_t *pcap;

    *out = NULL;
    error[0] = '\0';
    CaptureResult result = open_device(device, filter, &pcap, error);
    if (result != CAPTURE_OK)
        return result;

    Capture *c = calloc(1, sizeof *c);
    CapturedPacket *queue = calloc(QUEUE_SIZE, sizeof *queue);
    if (!c || !queue) {
        free(c);
        free(queue);
        pcap_close(pcap);
        snprintf(error, CAPTURE_ERROR_LEN, "Not enough memory to start capturing.");
        return CAPTURE_FAILED;
    }
    c->pcap = pcap;
    c->handler = handler;
    c->user = user;
    c->queue = queue;
    c->link_type = pcap_datalink(pcap);
    atomic_init(&c->stopping, false);
    pthread_mutex_init(&c->lock, NULL);
    if (pthread_create(&c->thread, NULL, capture_thread, c) != 0) {
        capture_free(c);
        snprintf(error, CAPTURE_ERROR_LEN, "Could not start the capture thread.");
        return CAPTURE_FAILED;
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
    struct pcap_stat kernel;

    pthread_mutex_lock(&c->lock);
    CaptureStats stats = c->stats;
    pthread_mutex_unlock(&c->lock);
    if (pcap_stats(c->pcap, &kernel) == 0)
        stats.dropped += kernel.ps_drop;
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

bool capture_list_devices(void (*add)(const char *name, void *user), void *user,
                          char error[CAPTURE_ERROR_LEN])
{
    /* Not network interfaces, and in formats decode_packet() cannot read. */
    static const char *const hidden[] = {"nflog", "nfqueue", "bluetooth", "usbmon", "dbus"};
    char message[PCAP_ERRBUF_SIZE] = "";
    pcap_if_t *devices = NULL;

    error[0] = '\0';
    if (pcap_findalldevs(&devices, message) != 0) {
        snprintf(error, CAPTURE_ERROR_LEN, "Could not list the interfaces: %s", message);
        return false;
    }
    for (pcap_if_t *d = devices; d; d = d->next) {
        bool skip = false;
        for (size_t i = 0; i < sizeof hidden / sizeof hidden[0]; i++)
            skip |= strncmp(d->name, hidden[i], strlen(hidden[i])) == 0;
        if (!skip)
            add(d->name, user);
    }
    pcap_freealldevs(devices);
    return true;
}

void capture_stop(Capture *c)
{
    if (!c)
        return;
    atomic_store(&c->stopping, true);
    pcap_breakloop(c->pcap);
    pthread_join(c->thread, NULL);
    capture_free(c);
}
