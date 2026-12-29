/* Banner recognition tests. No network. */
#include "../src/service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            failures++;                                                      \
        }                                                                    \
    } while (0)

typedef struct {
    const char *banner, *protocol, *shown, *cpe, *distro;
} Case;

#define CPE(rest) "cpe:2.3:a:" rest ":*:*:*:*:*:*"

/* cpe is NULL when there must be nothing to look up. */
static const Case CASES[] = {
    { "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n", "SSH", "OpenSSH 9.6p1",
      CPE("openbsd:openssh:9.6:p1"), "Ubuntu" },
    { "SSH-2.0-OpenSSH_for_Windows_9.5\r\n", "SSH", "OpenSSH for Windows 9.5",
      CPE("openbsd:openssh:9.5:*"), NULL },
    { "SSH-2.0-dropbear_2022.83\r\n", "SSH", "Dropbear SSH 2022.83",
      CPE("dropbear_ssh_project:dropbear_ssh:2022.83:*"), NULL },
    { "SSH-2.0-Go\r\n", "SSH", "Go", NULL, NULL },
    { "SSH-2.0-\r\n", "SSH", "SSH", NULL, NULL },
    { "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\n\r\n", "HTTP", "nginx 1.24.0",
      CPE("f5:nginx_open_source:1.24.0:*"), "Ubuntu" },
    { "HTTP/1.1 200 OK\r\nserver: Apache\r\n\r\n", "HTTP", "Apache", NULL, NULL },
    { "HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1.1\r\n\r\n", "HTTP", "Apache-Coyote 1.1",
      NULL, NULL },
    { "HTTP/1.1 200 OK\r\nServer: Apache Tomcat/9.0.1\r\n\r\n", "HTTP", "Apache", NULL, NULL },
    { "HTTP/1.0 200 OK\r\nServer: Jetty(9.4.39.v20210325)\r\n\r\n", "HTTP", "Jetty 9.4.39",
      CPE("eclipse:jetty:9.4.39:20210325"), NULL },
    { "HTTP/1.1 200 OK\r\n\r\nServer: nginx/1.0\r\n", "HTTP", "HTTP", NULL, NULL },
    { "HTTP/1.1 200 OK\r\nServer: ../../x?a=b&c/1&2\r\n\r\n", "HTTP", "..", NULL, NULL },
    { "220 (vsFTPd 3.0.5)\r\n", "FTP", "vsftpd 3.0.5", CPE("vsftpd_project:vsftpd:3.0.5:*"),
      NULL },
    { "220 mail.example.com ESMTP Exim 4.96 Tue, 29 Dec 2026\r\n", "SMTP", "Exim 4.96",
      CPE("exim:exim:4.96:*"), NULL },
    { "220 mail ESMTP Postfix (Debian/GNU)\r\n", "SMTP", "Postfix", NULL, "Debian" },
    { "+OK Dovecot ready.\r\n", "POP3", "Dovecot", NULL, NULL },
    { "RFB 003.008\n", "VNC", "VNC", NULL, NULL },
    { "\xff\xfd\x18\xff\xfd\x20", "Telnet", "Telnet", NULL, NULL },
    { "$90\r\n# Server\r\nredis_version:7.2.4\r\nos:Linux\r\n", "Redis", "Redis 7.2.4",
      CPE("redis:redis:7.2.4:*"), NULL },
    { "-NOAUTH Authentication required.\r\n", "Redis", "Redis", NULL, NULL },
    { "VERSION 1.6.24\r\n", "Memcached", "Memcached 1.6.24",
      CPE("memcached:memcached:1.6.24:*"), NULL },
};

static void check_case(const Case *c, const char *data, size_t len)
{
    Service s;
    char text[80], cpe[160];
    CHECK(service_identify(&s, data, len) == SERVICE_KNOWN);
    service_describe(&s, text, sizeof text);
    bool found = s.n_software > 0 && software_cpe(&s.software[0], 0, cpe, sizeof cpe);
    if (strcmp(s.protocol, c->protocol) != 0 || strcmp(text, c->shown) != 0 ||
        found != (c->cpe != NULL) || (found && strcmp(cpe, c->cpe) != 0) ||
        (s.distro != NULL) != (c->distro != NULL) ||
        (c->distro && strcmp(s.distro, c->distro) != 0)) {
        printf("  FAIL %.50s\n    got %s, %s, %s, %s\n", c->banner, s.protocol, text,
               found ? cpe : "no name", s.distro ? s.distro : "no distro");
        failures++;
    }
}

static void test_banners(void)
{
    for (size_t i = 0; i < sizeof CASES / sizeof *CASES; i++)
        check_case(&CASES[i], CASES[i].banner, strlen(CASES[i].banner));
}

static void test_mysql(void)
{
    static const char MYSQL[] = "\x4a\0\0\0\x0a" "8.0.39-0ubuntu0.24.04.2\0rest";
    static const char MARIA[] = "\x4a\0\0\0\x0a" "5.5.5-10.11.6-MariaDB-0+deb12u1\0rest";
    static const char DENIED[] = "\x45\0\0\0\xff\x6a\x04Host 'x' is not allowed to connect to "
                                 "this MariaDB server";
    const Case mysql = { "mysql", "MySQL", "MySQL 8.0.39", CPE("oracle:mysql:8.0.39:*"),
                         "Ubuntu" };
    const Case maria = { "mariadb", "MySQL", "MariaDB 10.11.6",
                         CPE("mariadb:mariadb:10.11.6:*"), "Debian" };
    const Case denied = { "denied", "MySQL", "MariaDB", NULL, NULL };
    check_case(&mysql, MYSQL, sizeof MYSQL);
    check_case(&maria, MARIA, sizeof MARIA);
    check_case(&denied, DENIED, sizeof DENIED);
}

static void test_several_programs(void)
{
    static const char REPLY[] = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix) "
                                "OpenSSL/1.1.1k-fips\r\nX-Powered-By: PHP/7.4.3\r\n\r\n";
    Service s;
    char cpe[160];
    CHECK(service_identify(&s, REPLY, strlen(REPLY)) == SERVICE_KNOWN);
    CHECK(s.n_software == 3);
    CHECK(software_cpe(&s.software[0], 0, cpe, sizeof cpe) &&
          strcmp(cpe, CPE("apache:http_server:2.4.49:*")) == 0);
    CHECK(software_cpe(&s.software[1], 0, cpe, sizeof cpe) &&
          strcmp(cpe, CPE("openssl:openssl:1.1.1k:*")) == 0);
    CHECK(software_cpe(&s.software[2], 0, cpe, sizeof cpe) &&
          strcmp(cpe, CPE("php:php:7.4.3:*")) == 0);
}

static void test_next_steps(void)
{
    static const char TLS[] = { 0x15, 3, 1, 0, 2, 2, 70 };
    static const char PLAIN[] = "HTTP/1.1 400 Bad Request\r\nServer: nginx/1.24.0\r\n\r\n"
                                "The plain HTTP request was sent to HTTPS port";
    static const char REDIS[] = "-ERR wrong number of arguments for 'get' command\r\n";
    Service s;
    CHECK(service_identify(&s, TLS, sizeof TLS) == SERVICE_WANTS_TLS);
    CHECK(service_identify(&s, PLAIN, strlen(PLAIN)) == SERVICE_WANTS_TLS);
    CHECK(service_identify(&s, REDIS, strlen(REDIS)) == SERVICE_ASK_REDIS);
    CHECK(service_identify(&s, "ERROR\r\n", 7) == SERVICE_ASK_MEMCACHED);
    CHECK(service_identify(&s, "", 0) == SERVICE_UNKNOWN);
    CHECK(service_identify(&s, "hello\n", 6) == SERVICE_UNKNOWN);
}

/* Damaged banners must not crash it, and must never produce a name that could
 * change the meaning of a request to the database. */
static void test_damaged(void)
{
    static const char ALLOWED[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                  "0123456789.:_-*";
    srand(1);
    for (int round = 0; round < 200000; round++) {
        const char *banner = CASES[round % (sizeof CASES / sizeof *CASES)].banner;
        size_t len = strlen(banner);
        char *copy = malloc(len + 1); /* exact size, so that ASan sees overreads */
        memcpy(copy, banner, len);
        for (int i = rand() % 6; i > 0; i--)
            copy[rand() % len] = (char)rand();
        len = (size_t)rand() % (len + 1);
        char *exact = malloc(len ? len : 1);
        memcpy(exact, copy, len);
        Service s;
        char cpe[160];
        service_identify(&s, exact, len);
        for (int i = 0; i < s.n_software; i++)
            for (int which = 0; which < 2; which++)
                if (software_cpe(&s.software[i], which, cpe, sizeof cpe))
                    CHECK(strspn(cpe, ALLOWED) == strlen(cpe));
        free(exact);
        free(copy);
    }
}

int main(void)
{
    struct { const char *name; void (*run)(void); } tests[] = {
        { "banners", test_banners },
        { "MySQL and MariaDB greetings", test_mysql },
        { "several programs behind one port", test_several_programs },
        { "what to ask next", test_next_steps },
        { "200,000 damaged banners", test_damaged },
    };
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        int before = failures;
        printf("%s\n", tests[i].name);
        tests[i].run();
        printf("  %s\n", failures == before ? "ok" : "FAILED");
    }
    return failures != 0;
}
