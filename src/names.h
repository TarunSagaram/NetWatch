/*
 * The questions that make a device tell its name, and the answers.
 *   - a reverse lookup, understood by DNS servers (many home routers know the
 *     names of their devices) and, over mDNS, by Apple devices, Linux computers
 *     and printers themselves
 *   - a NetBIOS status request, answered by Windows computers and file servers
 * Answers come from strangers: every length is checked, and names are cleaned.
 */
#ifndef NAMES_H
#define NAMES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NAMES_PACKET 128 /* room enough for either question */

/* Both write the question into packet and return its length. */
size_t names_ask_reverse(uint8_t packet[NAMES_PACKET], uint16_t id, uint32_t address);
size_t names_ask_netbios(uint8_t packet[NAMES_PACKET], uint16_t id);

/* Both return false if the packet holds no usable name. */
bool names_read_reverse(const uint8_t *data, size_t len, uint32_t *address, char *name,
                        size_t size);
bool names_read_netbios(const uint8_t *data, size_t len, char *name, size_t size);

/* Reads the name that the sender of an mDNS announcement gives itself. */
bool names_read_mdns(const uint8_t *data, size_t len, uint32_t sender, char *name, size_t size);

/* Removes endings such as ".local" and characters that don't belong in a device
 * name. Returns false if nothing is left. */
bool names_clean(char *name);

#endif
