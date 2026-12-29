/* Captures packets on a background thread. No GTK here. There are two ways to
 * read them: capture_drain() on a timer, so a burst of traffic cannot flood the
 * window's event loop, or a handler called on the capture thread. */
#ifndef CAPTURE_H
#define CAPTURE_H

#include <sys/time.h>

#include "decode.h"

#define CAPTURE_RAW_BYTES 512 /* bytes kept per packet for the hex view */
#define CAPTURE_ERROR_LEN 512

typedef struct {
    struct timeval time;
    uint32_t wire_length;
    uint16_t raw_length;
    uint8_t raw[CAPTURE_RAW_BYTES];
    PacketInfo info;
    const uint8_t *data; /* all captured bytes, but only inside a handler; else NULL */
} CapturedPacket;

typedef struct {
    unsigned long captured;
    unsigned long dropped; /* by the kernel, or because the window fell behind */
} CaptureStats;

typedef enum { CAPTURE_OK, CAPTURE_NO_PERMISSION, CAPTURE_BAD_FILTER, CAPTURE_FAILED } CaptureResult;

typedef struct Capture Capture;

/* Runs on a capture thread for each packet, one at a time. */
typedef void (*CaptureHandler)(const CapturedPacket *packet, void *user);

/* Starts capturing. filter is a pcap expression such as "tcp port 443", or NULL.
 * With a handler, packets go to it; without one, they wait for capture_drain().
 * On failure *out is NULL and error holds a sentence to show the user. */
CaptureResult capture_start(const char *device, const char *filter, CaptureHandler handler,
                            void *user, Capture **out, char error[CAPTURE_ERROR_LEN]);

/* Copies up to max waiting packets, oldest first, and returns how many. */
size_t capture_drain(Capture *capture, CapturedPacket *packets, size_t max);

CaptureStats capture_stats(Capture *capture);

/* False once the capture has ended by itself, e.g. the interface went away.
 * error then says why. */
bool capture_running(Capture *capture, char error[CAPTURE_ERROR_LEN]);

/* Calls add for each network interface this app can read, the most useful first.
 * Returns false and fills error if the list is not available. */
bool capture_list_devices(void (*add)(const char *name, void *user), void *user,
                          char error[CAPTURE_ERROR_LEN]);

/* Stops the thread, waits for it, and frees everything. NULL is allowed. */
void capture_stop(Capture *capture);

#endif
