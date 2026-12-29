#include "capture_system.h"

#include <stdio.h>
#include <string.h>

bool capture_library_ready(void)
{
    return true;
}

size_t capture_names(const char *device, char names[][CAPTURE_NAME_LEN], size_t max)
{
    (void)max;
    snprintf(names[0], CAPTURE_NAME_LEN, "%s", device);
    return 1;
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
