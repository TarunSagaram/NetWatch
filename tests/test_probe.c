/* Asks small fake servers what they run. Only touches 127.0.0.1. */
#include "../src/service_probe.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            failures++;                                                      \
        }                                                                    \
    } while (0)

/* A server that greets, or answers the questions it knows. */
typedef struct {
    const char *greeting;
    struct { const char *question, *answer; } replies[3];
    int fd;
    guint16 port;
} Fake;

static gpointer serve(gpointer data)
{
    Fake *fake = data;
    int client;
    while ((client = accept(fake->fd, NULL, NULL)) >= 0) {
        char question[1024] = "";
        if (fake->greeting)
            send(client, fake->greeting, strlen(fake->greeting), MSG_NOSIGNAL);
        else if (recv(client, question, sizeof question - 1, 0) > 0)
            for (int i = 0; i < 3 && fake->replies[i].question; i++)
                if (g_str_has_prefix(question, fake->replies[i].question))
                    send(client, fake->replies[i].answer, strlen(fake->replies[i].answer),
                         MSG_NOSIGNAL);
        close(client);
    }
    return NULL;
}

static void probe_fake(Fake *fake, Service *service)
{
    struct sockaddr_in sa = { .sin_family = AF_INET,
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t len = sizeof sa;
    fake->fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(fake->fd, (struct sockaddr *)&sa, len) == 0 && listen(fake->fd, 8) == 0);
    getsockname(fake->fd, (struct sockaddr *)&sa, &len);
    fake->port = ntohs(sa.sin_port);
    GThread *thread = g_thread_new("fake", serve, fake);

    ScanTarget target;
    CHECK(scan_resolve("127.0.0.1", &target) == 0);
    service_probe(&target, fake->port, "127.0.0.1", NULL, service);
    shutdown(fake->fd, SHUT_RDWR); /* ends accept() */
    g_thread_join(thread);
    close(fake->fd);
}

static void expect(Fake fake, const char *shown)
{
    Service service;
    char text[80];
    probe_fake(&fake, &service);
    service_describe(&service, text, sizeof text);
    if (strcmp(text, shown) != 0)
        printf("  got \"%s\", not \"%s\"\n", text, shown);
    CHECK(strcmp(text, shown) == 0);
}

static void test_greeting(void)
{
    expect((Fake){ .greeting = "SSH-2.0-OpenSSH_9.6p1\r\n" }, "OpenSSH 9.6p1");
}

static void test_web(void)
{
    expect((Fake){ .replies = { { "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n",
                                  "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n" } } },
           "nginx 1.24.0");
}

static void test_redis(void)
{
    expect((Fake){ .replies = { { "GET", "-ERR wrong number of arguments for 'get' command\r\n" },
                                { "INFO", "$40\r\n# Server\r\nredis_version:7.2.4\r\n\r\n" } } },
           "Redis 7.2.4");
}

static void test_memcached(void)
{
    expect((Fake){ .replies = { { "GET", "ERROR\r\n" },
                                { "version", "VERSION 1.6.24\r\n" } } }, "Memcached 1.6.24");
}

static void test_silent(void)
{
    expect((Fake){ 0 }, "");
}

static void test_cancelled(void)
{
    ScanTarget target;
    Service service;
    GCancellable *cancel = g_cancellable_new();
    g_cancellable_cancel(cancel);
    CHECK(scan_resolve("127.0.0.1", &target) == 0);
    service_probe(&target, 9, "127.0.0.1", cancel, &service);
    CHECK(service.protocol[0] == '\0');
    g_object_unref(cancel);
}

int main(void)
{
    struct { const char *name; void (*run)(void); } tests[] = {
        { "a server that speaks first", test_greeting },
        { "a web server", test_web },
        { "Redis", test_redis },
        { "Memcached", test_memcached },
        { "a server that says nothing", test_silent },
        { "cancelled", test_cancelled },
    };
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        int before = failures;
        printf("%s\n", tests[i].name);
        tests[i].run();
        printf("  %s\n", failures == before ? "ok" : "FAILED");
    }
    return failures != 0;
}
