/* Finds Npcap, and gives its devices the names that Windows shows for them. */
#include "net.h"

#include <iphlpapi.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NPCAP_KEEP_NAMES
#include "capture_system.h"
#include "router.h"

#define PREFIX "\\Device\\NPF_"
#define LOOPBACK PREFIX "Loopback" /* traffic from this computer to itself */
#define LOOPBACK_LABEL "Loopback"

struct Npcap npcap;
static bool ready;
static pthread_mutex_t loading = PTHREAD_MUTEX_INITIALIZER;

static bool load(void)
{
    /* The full path, so that no other file of that name is ever loaded. */
    wchar_t path[MAX_PATH + 32];
    UINT len = GetSystemDirectoryW(path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH)
        return false;
    wcscat(path, L"\\Npcap\\wpcap.dll");
    HMODULE library = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!library)
        return false;

    struct { const char *name; void *place; } functions[] = {
#define F(name) { #name, &npcap.name##_ },
        NPCAP_FUNCTIONS(F)
#undef F
    };
    for (size_t i = 0; i < sizeof functions / sizeof functions[0]; i++) {
        FARPROC found = GetProcAddress(library, functions[i].name);
        if (!found) {
            FreeLibrary(library);
            return false;
        }
        memcpy(functions[i].place, &found, sizeof found);
    }
    return true;
}

/* Tries again each time, because Npcap may be installed while the app is open. */
bool capture_library_ready(void)
{
    pthread_mutex_lock(&loading);
    if (!ready)
        ready = load();
    pthread_mutex_unlock(&loading);
    return ready;
}

static IP_ADAPTER_ADDRESSES *read_adapters(void)
{
    const ULONG flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_DNS_SERVER;
    ULONG size = 32768;
    for (int i = 0; i < 4; i++) { /* the list can grow in between */
        IP_ADAPTER_ADDRESSES *all = malloc(size);
        if (!all || GetAdaptersAddresses(AF_UNSPEC, flags, NULL, all, &size) == NO_ERROR)
            return all;
        free(all);
    }
    return NULL;
}

static void label_of(const IP_ADAPTER_ADDRESSES *adapter, char label[CAPTURE_NAME_LEN])
{
    if (WideCharToMultiByte(CP_UTF8, 0, adapter->FriendlyName, -1, label, CAPTURE_NAME_LEN, NULL,
                            NULL) == 0)
        snprintf(label, CAPTURE_NAME_LEN, "%s", adapter->AdapterName);
}

size_t capture_names(const char *device, char names[][CAPTURE_NAME_LEN], size_t max)
{
    bool any = strcmp(device, "any") == 0;
    size_t n = 0;

    if (max > 0 && (any || strcmp(device, LOOPBACK_LABEL) == 0))
        snprintf(names[n++], CAPTURE_NAME_LEN, "%s", LOOPBACK);
    if (n > 0 && !any)
        return n;

    /* Also those that are offline now, as they may come online later. */
    IP_ADAPTER_ADDRESSES *all = read_adapters();
    for (IP_ADAPTER_ADDRESSES *a = all; a && n < max; a = a->Next) {
        char label[CAPTURE_NAME_LEN];
        label_of(a, label);
        if (a->IfType != IF_TYPE_SOFTWARE_LOOPBACK && (any || strcmp(label, device) == 0 ||
                                                      strcmp(a->AdapterName, device) == 0))
            snprintf(names[n++], CAPTURE_NAME_LEN, PREFIX "%s", a->AdapterName);
    }
    free(all);
    if (n == 0 && max > 0)
        snprintf(names[n++], CAPTURE_NAME_LEN, "%s", device);
    return n;
}

bool capture_list_devices(void (*add)(const char *name, void *user), void *user,
                          char error[CAPTURE_ERROR_LEN])
{
    IP_ADAPTER_ADDRESSES *all = read_adapters();
    Router router;

    error[0] = '\0';
    router_find(&router);
    for (int others = 0; others < 2; others++) /* the way to the internet first */
        for (IP_ADAPTER_ADDRESSES *a = all; a; a = a->Next) {
            char label[CAPTURE_NAME_LEN];
            bool main_one = _stricmp(a->AdapterName, router.device) == 0;
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
                main_one == (others == 1))
                continue;
            label_of(a, label);
            add(label, user);
        }
    free(all);
    add("any", user);
    add(LOOPBACK_LABEL, user);
    return true;
}
