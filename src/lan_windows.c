/* What Windows knows about the local network and its router. */
#include "lan.h"

#include "net.h"

#include <iphlpapi.h>
#include <netioapi.h>
#include <stdlib.h>
#include <string.h>

static IP_ADAPTER_ADDRESSES *read_adapters(ULONG family)
{
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG size = 32768;
    net_init();
    for (int i = 0; i < 4; i++) { /* the list can grow in between */
        IP_ADAPTER_ADDRESSES *all = malloc(size);
        if (!all || GetAdaptersAddresses(family, flags, NULL, all, &size) == NO_ERROR)
            return all;
        free(all);
    }
    return NULL;
}

size_t lan_interfaces(LanInterface *found, size_t max)
{
    IP_ADAPTER_ADDRESSES *all = read_adapters(AF_INET);
    size_t n = 0;

    for (IP_ADAPTER_ADDRESSES *a = all; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            continue;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u && n < max; u = u->Next) {
            if (u->Address.lpSockaddr->sa_family != AF_INET)
                continue;
            const struct sockaddr_in *in = (const void *)u->Address.lpSockaddr;
            unsigned bits = u->OnLinkPrefixLength;
            LanInterface *lan = &found[n++];
            memset(lan, 0, sizeof *lan);
            snprintf(lan->device, sizeof lan->device, "%s", a->AdapterName);
            lan->address = ntohl(in->sin_addr.s_addr);
            lan->mask = bits == 0 ? 0 : UINT32_MAX << (32 - (bits > 32 ? 32 : bits));
            lan->has_mac = a->PhysicalAddressLength == 6;
            if (lan->has_mac)
                memcpy(lan->mac, a->PhysicalAddress, 6);
        }
    }
    free(all);
    return n;
}

bool lan_is_own_address(const char *address)
{
    IP_ADAPTER_ADDRESSES *all = read_adapters(AF_UNSPEC);
    bool found = false;

    for (IP_ADAPTER_ADDRESSES *a = all; a && !found; a = a->Next)
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u && !found; u = u->Next) {
            const struct sockaddr *sa = u->Address.lpSockaddr;
            char text[INET6_ADDRSTRLEN];
            if (sa->sa_family == AF_INET)
                inet_ntop(AF_INET, &((const struct sockaddr_in *)sa)->sin_addr, text, sizeof text);
            else
                inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)sa)->sin6_addr, text,
                          sizeof text);
            found = strcmp(text, address) == 0;
        }
    free(all);
    return found;
}

uint32_t lan_name_server(void)
{
    IP_ADAPTER_ADDRESSES *all = read_adapters(AF_INET);
    uint32_t found = 0;
    ULONG best = 0;
    for (IP_ADAPTER_ADDRESSES *a = all; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || (found && a->Ipv4Metric >= best))
            continue;
        for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress; d; d = d->Next)
            if (d->Address.lpSockaddr->sa_family == AF_INET) {
                found = ntohl(((struct sockaddr_in *)d->Address.lpSockaddr)->sin_addr.s_addr);
                best = a->Ipv4Metric;
                break;
            }
    }
    free(all);
    return found;
}

bool lan_is_behind_windows(void)
{
    return false; /* this is Windows itself */
}

static NeighbourState neighbour_state(NL_NEIGHBOR_STATE state)
{
    switch (state) {
    case NlnsReachable:
    case NlnsPermanent: return NEIGHBOUR_PRESENT;
    case NlnsIncomplete:
    case NlnsProbe:
    case NlnsDelay: return NEIGHBOUR_ASKING;
    case NlnsStale: return NEIGHBOUR_OLD;
    default: return NEIGHBOUR_GONE;
    }
}

size_t lan_neighbours(Neighbour *found, size_t max)
{
    MIB_IPNET_TABLE2 *table;
    size_t n = 0;

    if (GetIpNetTable2(AF_INET, &table) != NO_ERROR)
        return 0;
    for (ULONG i = 0; i < table->NumEntries && n < max; i++) {
        const MIB_IPNET_ROW2 *row = &table->Table[i];
        /* Broadcast and multicast addresses are listed as permanent. */
        if (row->PhysicalAddressLength == 6 && (row->PhysicalAddress[0] & 1))
            continue;
        Neighbour *neighbour = &found[n++];
        memset(neighbour, 0, sizeof *neighbour);
        neighbour->address = ntohl(row->Address.Ipv4.sin_addr.s_addr);
        neighbour->state = neighbour_state(row->State);
        /* An address that never answered has an empty one. */
        static const uint8_t none[6];
        neighbour->has_mac = row->PhysicalAddressLength == 6 &&
                             memcmp(row->PhysicalAddress, none, 6) != 0;
        if (neighbour->has_mac)
            memcpy(neighbour->mac, row->PhysicalAddress, 6);
    }
    FreeMibTable(table);
    return n;
}

/* A copy of the list travels with the program. */
FILE *lan_open_makers(void)
{
    wchar_t path[MAX_PATH + 32];
    DWORD len = GetModuleFileNameW(NULL, path, MAX_PATH);
    while (len > 0 && path[len - 1] != L'\\')
        len--;
    wcscpy(path + len, L"makers.txt");
    return _wfopen(path, L"r");
}

bool router_find(Router *router)
{
    MIB_IPFORWARD_TABLE2 *routes;
    const MIB_IPFORWARD_ROW2 *best = NULL;
    ULONG best_metric = 0;

    memset(router, 0, sizeof *router);
    net_init();
    if (GetIpForwardTable2(AF_INET, &routes) != NO_ERROR)
        return false;
    for (ULONG i = 0; i < routes->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2 *row = &routes->Table[i];
        MIB_IPINTERFACE_ROW link = { .Family = AF_INET, .InterfaceLuid = row->InterfaceLuid };
        if (row->DestinationPrefix.PrefixLength != 0 || row->NextHop.Ipv4.sin_addr.s_addr == 0 ||
            GetIpInterfaceEntry(&link) != NO_ERROR || !link.Connected)
            continue;
        ULONG metric = row->Metric + link.Metric;
        if (best && metric >= best_metric)
            continue;
        best = row;
        best_metric = metric;
    }
    if (best) {
        GUID g;
        inet_ntop(AF_INET, &best->NextHop.Ipv4.sin_addr, router->address, sizeof router->address);
        if (ConvertInterfaceLuidToGuid(&best->InterfaceLuid, &g) == NO_ERROR)
            snprintf(router->device, sizeof router->device,
                     "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.Data1, g.Data2,
                     g.Data3, g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4],
                     g.Data4[5], g.Data4[6], g.Data4[7]);
        MIB_IPNET_ROW2 arp = { .Address = best->NextHop, .InterfaceLuid = best->InterfaceLuid };
        if (GetIpNetEntry2(&arp) == NO_ERROR && arp.PhysicalAddressLength == 6 &&
            neighbour_state(arp.State) != NEIGHBOUR_GONE && arp.State != NlnsIncomplete) {
            memcpy(router->mac, arp.PhysicalAddress, 6);
            router->has_mac = true;
        }
    }
    FreeMibTable(routes);
    return best != NULL;
}
