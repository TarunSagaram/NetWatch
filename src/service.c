#include "service.h"
#include "compat.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

typedef struct {
    const char *banner; /* how the program names itself */
    const char *name;   /* how to show it */
    const char *products[2];
} Product;

/* The products are the names that the NVD files each program under. */
static const Product PRODUCTS[] = {
    { "OpenSSH", "OpenSSH", { "openbsd:openssh" } },
    { "OpenSSH_for_Windows", "OpenSSH for Windows", { "openbsd:openssh" } },
    { "dropbear", "Dropbear SSH", { "dropbear_ssh_project:dropbear_ssh" } },
    { "Apache", "Apache", { "apache:http_server" } },
    { "nginx", "nginx", { "f5:nginx_open_source", "f5:nginx" } },
    { "lighttpd", "lighttpd", { "lighttpd:lighttpd" } },
    { "Microsoft-IIS", "Microsoft IIS", { "microsoft:internet_information_services" } },
    { "Jetty", "Jetty", { "eclipse:jetty" } },
    { "gunicorn", "Gunicorn", { "benoitc:gunicorn", "gunicorn:gunicorn" } },
    { "Werkzeug", "Werkzeug", { "palletsprojects:werkzeug" } },
    { "SimpleHTTP", "Python SimpleHTTP", { NULL } },
    { "Python", "Python", { "python:python" } },
    { "PHP", "PHP", { "php:php" } },
    { "OpenSSL", "OpenSSL", { "openssl:openssl" } },
    { "vsFTPd", "vsftpd", { "vsftpd_project:vsftpd" } },
    { "ProFTPD", "ProFTPD", { "proftpd:proftpd" } },
    { "Pure-FTPd", "Pure-FTPd", { NULL } },
    { "FileZilla Server", "FileZilla Server", { "filezilla-project:filezilla_server" } },
    { "Exim", "Exim", { "exim:exim" } },
    { "Postfix", "Postfix", { "postfix:postfix" } },
    { "Sendmail", "Sendmail", { "sendmail:sendmail" } },
    { "Dovecot", "Dovecot", { "dovecot:dovecot" } },
    { "MariaDB", "MariaDB", { "mariadb:mariadb" } },
    { "MySQL", "MySQL", { "oracle:mysql" } },
    { "Redis", "Redis", { "redis:redis" } },
    { "memcached", "Memcached", { "memcached:memcached" } },
};
#define N_PRODUCTS (sizeof PRODUCTS / sizeof *PRODUCTS)

static const struct { const char *mark, *name; } DISTROS[] = {
    { "ubuntu", "Ubuntu" }, { "raspbian", "Raspbian" }, { "debian", "Debian" },
    { "+deb", "Debian" }, { "red hat", "Red Hat" }, { "rhel", "Red Hat" },
    { "centos", "CentOS" }, { "fedora", "Fedora" }, { "almalinux", "AlmaLinux" },
    { "rocky", "Rocky Linux" }, { "freebsd", "FreeBSD" },
};

static bool starts_with(const char *text, const char *prefix)
{
    return strncmp(text, prefix, strlen(prefix)) == 0;
}

static void set_protocol(Service *service, const char *name)
{
    snprintf(service->protocol, sizeof service->protocol, "%s", name);
}

static void find_distro(Service *service, const char *text)
{
    for (size_t i = 0; !service->distro && i < sizeof DISTROS / sizeof *DISTROS; i++)
        if (strcasestr(text, DISTROS[i].mark))
            service->distro = DISTROS[i].name;
}

/* Reads a version, which must start with a digit, and stops at the first
 * character that never belongs to one. That keeps it safe to put in a URL. */
static void read_version(Software *software, const char *text)
{
    size_t n = 0;
    if (!isdigit((unsigned char)*text))
        return;
    while (n + 1 < sizeof software->version &&
           (isalnum((unsigned char)text[n]) || text[n] == '.'))
        n++;
    while (n > 0 && text[n - 1] == '.')
        n--;
    memcpy(software->version, text, n);
    software->version[n] = '\0';

    /* "9.6p1" is version 9.6, update p1; "9.4.39.v20210325" works alike. */
    const char *mark = strcmp(software->name, "OpenSSH") == 0 ? "p"
                     : strcmp(software->name, "Jetty") == 0 ? ".v" : NULL;
    char *split = mark ? strstr(software->version, mark) : NULL;
    if (split) {
        const char *update = split + strlen(mark);
        if (*mark == 'p')
            update = split;
        snprintf(software->update, sizeof software->update, "%.15s", update);
        *split = '\0';
    }
}

static Software *add_software(Service *service, const char *name)
{
    for (int i = 0; i < service->n_software; i++)
        if (strcmp(service->software[i].name, name) == 0)
            return NULL;
    if (service->n_software == SERVICE_MAX_SOFTWARE)
        return NULL;
    Software *software = &service->software[service->n_software++];
    memset(software, 0, sizeof *software);
    snprintf(software->name, sizeof software->name, "%s", name);
    return software;
}

static Software *add_product(Service *service, const Product *product)
{
    Software *software = add_software(service, product->name);
    if (software)
        memcpy(software->products, product->products, sizeof software->products);
    return software;
}

static const Product *product_named(const char *banner)
{
    for (size_t i = 0; i < N_PRODUCTS; i++)
        if (strcasecmp(PRODUCTS[i].banner, banner) == 0)
            return &PRODUCTS[i];
    return NULL;
}

/* Recognises a product name at text, and points version at what follows it.
 * "Apache Tomcat" is another program, but "Dovecot ready" is still Dovecot. */
static bool match_product(const char *text, const Product *product, const char **version)
{
    size_t len = strlen(product->banner);
    if (strncasecmp(text, product->banner, len) != 0)
        return false;
    const char *after = text + len;
    *version = after;
    if (*after == '\0')
        return true;
    if (!strchr(" /_(", *after))
        return false;
    *version = after + 1;
    if (isdigit((unsigned char)after[1]))
        return true;
    return *after == ' ' && (!isalpha((unsigned char)after[1]) ||
                             strcmp(product->banner, "Apache") != 0);
}

/* Adds every known program named in one line of text, in the order given. */
static void find_products(Service *service, const char *line)
{
    for (const char *at = line; *at; at++) {
        if (at > line && isalnum((unsigned char)at[-1]))
            continue;
        for (size_t i = 0; i < N_PRODUCTS; i++) {
            const char *version;
            if (!match_product(at, &PRODUCTS[i], &version))
                continue;
            Software *software = add_product(service, &PRODUCTS[i]);
            if (software)
                read_version(software, version);
            break;
        }
    }
    find_distro(service, line);
}

/* Keeps the name of a program that is not in the table, as "name/version". */
static void add_unlisted(Service *service, const char *text)
{
    char name[sizeof ((Software *)0)->name];
    size_t n = strcspn(text, "/ (");
    if (n == 0)
        return;
    snprintf(name, sizeof name, "%.*s", n < 39 ? (int)n : 39, text);
    Software *software = add_software(service, name);
    if (software && text[n] == '/')
        read_version(software, text + n + 1);
}

/* Copies the value of an HTTP header into buf. */
static bool http_header(const char *text, const char *name, char *buf, size_t size)
{
    size_t len = strlen(name);
    for (const char *line = strchr(text, '\n'); line; line = strchr(line, '\n')) {
        line++;
        if (*line == '\r' || *line == '\n')
            break; /* the body starts here */
        if (strncasecmp(line, name, len) == 0 && line[len] == ':') {
            line += len + 1;
            line += strspn(line, " \t");
            snprintf(buf, size, "%.*s", (int)strcspn(line, "\r\n"), line);
            return true;
        }
    }
    return false;
}

static ServiceNext identify_http(Service *service, const char *text)
{
    char value[256];
    if (starts_with(text + strcspn(text, " "), " 400") && strcasestr(text, "HTTPS"))
        return SERVICE_WANTS_TLS;
    set_protocol(service, "HTTP");
    if (http_header(text, "Server", value, sizeof value)) {
        find_products(service, value);
        if (service->n_software == 0)
            add_unlisted(service, value);
    }
    if (http_header(text, "X-Powered-By", value, sizeof value))
        find_products(service, value);
    return SERVICE_KNOWN;
}

/* "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" */
static ServiceNext identify_ssh(Service *service, const char *line)
{
    set_protocol(service, "SSH");
    const char *program = strchr(line + 4, '-');
    if (program) {
        find_products(service, program + 1);
        if (service->n_software == 0)
            add_unlisted(service, program + 1);
    }
    return SERVICE_KNOWN;
}

/* A MySQL server speaks first: a 3-byte length, a 0, then its protocol number
 * and version, or an error if this computer may not connect. */
static bool identify_mysql(Service *service, const char *data, size_t len)
{
    if (len < 7 || data[3] != 0 || data[2] != 0)
        return false;
    const char *text = data + 5;
    if ((unsigned char)data[4] == 0xff && strstr(text + 2, "not allowed to connect")) {
        set_protocol(service, "MySQL");
        add_product(service, product_named(strstr(text + 2, "MariaDB") ? "MariaDB" : "MySQL"));
        return true;
    }
    if (data[4] != 10 || !isdigit((unsigned char)*text))
        return false;
    bool maria = strcasestr(text, "MariaDB") != NULL;
    /* MariaDB puts this in front so that old MySQL programs accept it. */
    if (maria && starts_with(text, "5.5.5-"))
        text += 6;
    set_protocol(service, "MySQL");
    Software *software = add_product(service, product_named(maria ? "MariaDB" : "MySQL"));
    read_version(software, text);
    find_distro(service, text);
    return true;
}

static ServiceNext identify_database(Service *service, const char *name, const char *version)
{
    set_protocol(service, name);
    Software *software = add_product(service, product_named(name));
    if (software && version)
        read_version(software, version);
    return SERVICE_KNOWN;
}

ServiceNext service_identify(Service *service, const char *data, size_t len)
{
    char text[4096], line[256];
    const unsigned char *bytes = (const unsigned char *)data;

    memset(service, 0, sizeof *service);
    if (len == 0)
        return SERVICE_UNKNOWN;
    if (len >= sizeof text)
        len = sizeof text - 1;
    memcpy(text, data, len);
    text[len] = '\0';

    /* Formats that are not text. */
    if (len >= 3 && (bytes[0] == 0x15 || bytes[0] == 0x16) && bytes[1] == 3)
        return SERVICE_WANTS_TLS;
    if (len >= 3 && bytes[0] == 0xff && bytes[1] >= 0xfb && bytes[1] <= 0xfe) {
        set_protocol(service, "Telnet");
        return SERVICE_KNOWN;
    }
    if (identify_mysql(service, text, len))
        return SERVICE_KNOWN;

    snprintf(line, sizeof line, "%.*s", (int)strcspn(text, "\r\n"), text);
    for (char *p = line; *p; p++)
        if (!isprint((unsigned char)*p))
            *p = ' ';

    if (starts_with(text, "HTTP/"))
        return identify_http(service, text);
    if (starts_with(line, "SSH-"))
        return identify_ssh(service, line);
    if (starts_with(line, "220")) {
        set_protocol(service, strcasestr(line, "SMTP") ? "SMTP" : "FTP");
        find_products(service, line);
        return SERVICE_KNOWN;
    }
    if (starts_with(line, "+OK") || starts_with(line, "* OK")) {
        set_protocol(service, line[0] == '+' ? "POP3" : "IMAP");
        find_products(service, line);
        return SERVICE_KNOWN;
    }
    if (starts_with(line, "RFB ")) {
        set_protocol(service, "VNC");
        return SERVICE_KNOWN;
    }
    const char *redis = strstr(text, "redis_version:");
    if (text[0] == '$' && redis)
        return identify_database(service, "Redis", redis + strlen("redis_version:"));
    if (starts_with(line, "-NOAUTH") || starts_with(line, "-DENIED Redis"))
        return identify_database(service, "Redis", NULL);
    if (starts_with(line, "-ERR wrong number of arguments for 'get'")) {
        identify_database(service, "Redis", NULL);
        return SERVICE_ASK_REDIS;
    }
    if (starts_with(line, "VERSION "))
        return identify_database(service, "Memcached", line + 8);
    if (strcmp(line, "ERROR") == 0)
        return SERVICE_ASK_MEMCACHED;
    return SERVICE_UNKNOWN;
}

void software_describe(const Software *software, char *buf, size_t len)
{
    bool jetty = strcmp(software->name, "Jetty") == 0;
    snprintf(buf, len, "%s%s%s%s", software->name, software->version[0] ? " " : "",
             software->version, jetty ? "" : software->update);
}

void service_describe(const Service *service, char *buf, size_t len)
{
    if (service->n_software > 0)
        software_describe(&service->software[0], buf, len);
    else
        snprintf(buf, len, "%s%s", service->protocol,
                 service->tls && service->protocol[0] ? " over TLS" : "");
}

bool software_cpe(const Software *software, int which, char *buf, size_t len)
{
    const char *product = software->products[which];
    if (!product || !software->version[0])
        return false;
    int n = snprintf(buf, len, "cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*", product, software->version,
                     software->update[0] ? software->update : "*");
    return n > 0 && (size_t)n < len;
}
