/* The parts of capturing that differ between Linux and Windows. Only capture.c
 * and capture_linux.c or capture_windows.c use this. */
#ifndef CAPTURE_SYSTEM_H
#define CAPTURE_SYSTEM_H

#include <pcap/pcap.h>
#include <stdbool.h>
#include <stddef.h>

#include "capture.h"

#define CAPTURE_NAME_LEN 128
#define CAPTURE_MAX_SOURCES 32

/* Whether the capture library is there. On Linux it always is. */
bool capture_library_ready(void);

/* What libpcap calls the device that the user chose. Linux can read from "any"
 * by itself. Windows can't, so there it stands for many names. */
size_t capture_names(const char *device, char names[][CAPTURE_NAME_LEN], size_t max);

#ifdef _WIN32
/* Npcap is a driver that the user installs, so its functions are looked up while
 * running. Without it, the rest of the app still works. */
#define NPCAP_FUNCTIONS(F)                                                           \
    F(pcap_activate) F(pcap_breakloop) F(pcap_close) F(pcap_compile) F(pcap_create)  \
    F(pcap_datalink) F(pcap_dispatch) F(pcap_freecode) F(pcap_geterr)                \
    F(pcap_set_buffer_size) F(pcap_set_promisc) F(pcap_set_snaplen)                  \
    F(pcap_set_timeout) F(pcap_setfilter) F(pcap_stats)
#define F(name) __typeof__(name) *name##_;
extern struct Npcap { NPCAP_FUNCTIONS(F) } npcap;
#undef F
#ifndef NPCAP_KEEP_NAMES /* capture_windows.c needs the names themselves */
#define pcap_activate npcap.pcap_activate_
#define pcap_breakloop npcap.pcap_breakloop_
#define pcap_close npcap.pcap_close_
#define pcap_compile npcap.pcap_compile_
#define pcap_create npcap.pcap_create_
#define pcap_datalink npcap.pcap_datalink_
#define pcap_dispatch npcap.pcap_dispatch_
#define pcap_freecode npcap.pcap_freecode_
#define pcap_geterr npcap.pcap_geterr_
#define pcap_set_buffer_size npcap.pcap_set_buffer_size_
#define pcap_set_promisc npcap.pcap_set_promisc_
#define pcap_set_snaplen npcap.pcap_set_snaplen_
#define pcap_set_timeout npcap.pcap_set_timeout_
#define pcap_setfilter npcap.pcap_setfilter_
#define pcap_stats npcap.pcap_stats_
#endif
#endif

#endif
