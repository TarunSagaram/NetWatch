#include "certificate.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

enum {
    TAG_INTEGER = 0x02,
    TAG_BITS = 0x03,
    TAG_BYTES = 0x04,
    TAG_OID = 0x06,
    TAG_SHORT_TIME = 0x17,
    TAG_LONG_TIME = 0x18,
    TAG_SEQUENCE = 0x30,
    TAG_SET = 0x31,
    TAG_VERSION = 0xA0,
    TAG_EXTENSIONS = 0xA3,
    TAG_DNS_NAME = 0x82,
    TAG_IP_ADDRESS = 0x87
};

/* A certificate is a tree of elements, each a tag, a size and its content. */
typedef struct {
    const uint8_t *p;
    size_t left;
} Der;

/* Takes the next element off the front. All reads are bounds-checked here. */
static bool next(Der *in, uint8_t *tag, Der *content)
{
    if (in->left < 2)
        return false;
    size_t size = in->p[1], header = 2;
    if (size >= 0x80) {
        size_t bytes = size & 0x7F;
        if (bytes == 0 || bytes > 3 || in->left < 2 + bytes)
            return false;
        size = 0;
        for (size_t i = 0; i < bytes; i++)
            size = size << 8 | in->p[2 + i];
        header += bytes;
    }
    if (in->left - header < size)
        return false;
    *tag = in->p[0];
    *content = (Der){in->p + header, size};
    in->p += header + size;
    in->left -= header + size;
    return true;
}

static bool expect(Der *in, uint8_t tag, Der *content)
{
    uint8_t found;
    return next(in, &found, content) && found == tag;
}

static bool is_oid(Der oid, const char *bytes, size_t length)
{
    return oid.left == length && memcmp(oid.p, bytes, length) == 0;
}
#define IS_OID(oid, text) is_oid(oid, text, sizeof(text) - 1)

/* ---- Names ---- */

/* Control characters could disturb the window, so they are replaced. */
static void copy_text(Der from, char *to, size_t size)
{
    size_t n = from.left < size - 1 ? from.left : size - 1;
    for (size_t i = 0; i < n; i++)
        to[i] = from.p[i] < 0x20 || from.p[i] == 0x7F ? '?' : (char)from.p[i];
    to[n] = '\0';
}

/* A name is a list of parts. Picks the person or company, or the common name. */
static void read_name(Der name, bool prefer_organisation, char *out, size_t size)
{
    char common[128] = "", organisation[128] = "";
    Der set, pair, oid, value;
    uint8_t tag;

    while (expect(&name, TAG_SET, &set)) {
        if (!expect(&set, TAG_SEQUENCE, &pair) || !expect(&pair, TAG_OID, &oid) ||
            !next(&pair, &tag, &value))
            continue;
        if (IS_OID(oid, "\x55\x04\x03"))
            copy_text(value, common, sizeof common);
        else if (IS_OID(oid, "\x55\x04\x0A"))
            copy_text(value, organisation, sizeof organisation);
    }
    if (prefer_organisation && organisation[0] && common[0])
        snprintf(out, size, "%.60s (%.60s)", organisation, common);
    else
        snprintf(out, size, "%s", common[0] ? common : organisation);
}

static void add_site(Certificate *out, const char *site)
{
    size_t used = strlen(out->names);
    out->n_names++;
    if (used + strlen(site) + 3 <= sizeof out->names)
        snprintf(out->names + used, sizeof out->names - used, "%s%s", used ? ", " : "", site);
}

static void read_sites(Der value, Certificate *out)
{
    Der list, item;
    uint8_t tag;
    char text[256];

    if (!expect(&value, TAG_SEQUENCE, &list))
        return;
    while (next(&list, &tag, &item)) {
        if (tag == TAG_DNS_NAME) {
            copy_text(item, text, sizeof text);
            add_site(out, text);
        } else if (tag == TAG_IP_ADDRESS && (item.left == 4 || item.left == 16)) {
            inet_ntop(item.left == 4 ? AF_INET : AF_INET6, item.p, text, sizeof text);
            add_site(out, text);
        }
    }
}

static void read_extensions(Der wrapper, Certificate *out)
{
    Der list, extension, oid, value;
    uint8_t tag;

    if (!expect(&wrapper, TAG_SEQUENCE, &list))
        return;
    while (expect(&list, TAG_SEQUENCE, &extension)) {
        if (!expect(&extension, TAG_OID, &oid) || !IS_OID(oid, "\x55\x1D\x11"))
            continue;
        while (next(&extension, &tag, &value)) /* may start with a "critical" mark */
            if (tag == TAG_BYTES)
                read_sites(value, out);
    }
}

/* ---- Dates ---- */

static int64_t days_since_1970(int year, int month, int day)
{
    /* Counts years from March, so that a leap day comes last. */
    if (month <= 2) {
        year--;
        month += 12;
    }
    return 365LL * year + year / 4 - year / 100 + year / 400 + (153 * (month - 3) + 2) / 5 +
           day - 1 - 719468;
}

static bool read_time(Der *in, int64_t *out)
{
    uint8_t tag;
    Der text;
    int part[7]; /* two digits each: century, year, month, day, hour, minute, second */

    if (!next(in, &tag, &text) || (tag != TAG_SHORT_TIME && tag != TAG_LONG_TIME))
        return false;
    int first = tag == TAG_SHORT_TIME;
    if (text.left != (first ? 13u : 15u) || text.p[text.left - 1] != 'Z')
        return false;
    for (int i = first; i < 7; i++) {
        const uint8_t *digits = text.p + 2 * (i - first);
        if (digits[0] < '0' || digits[0] > '9' || digits[1] < '0' || digits[1] > '9')
            return false;
        part[i] = (digits[0] - '0') * 10 + digits[1] - '0';
    }
    if (first)
        part[0] = part[1] < 50 ? 20 : 19;
    if (part[2] < 1 || part[2] > 12 || part[3] < 1 || part[3] > 31 || part[4] > 23 ||
        part[5] > 59 || part[6] > 60)
        return false;
    *out = days_since_1970(part[0] * 100 + part[1], part[2], part[3]) * 86400 +
           part[4] * 3600 + part[5] * 60 + part[6];
    return true;
}

/* ---- Algorithms ---- */

static void read_signature(Der algorithm, Certificate *out)
{
    static const struct {
        const char *oid;
        size_t length;
        const char *name;
        bool weak;
    } known[] = {
#define SIGNATURE(oid, name, weak) {oid, sizeof(oid) - 1, name, weak}
        SIGNATURE("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x02", "MD2 with RSA", true),
        SIGNATURE("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x04", "MD5 with RSA", true),
        SIGNATURE("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x05", "SHA-1 with RSA", true),
        SIGNATURE("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A", "RSA-PSS", false),
        SIGNATURE("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0B", "SHA-256 with RSA", false),
        SIGNATURE("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0C", "SHA-384 with RSA", false),
        SIGNATURE("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0D", "SHA-512 with RSA", false),
        SIGNATURE("\x2A\x86\x48\xCE\x3D\x04\x01", "SHA-1 with ECDSA", true),
        SIGNATURE("\x2A\x86\x48\xCE\x3D\x04\x03\x02", "SHA-256 with ECDSA", false),
        SIGNATURE("\x2A\x86\x48\xCE\x3D\x04\x03\x03", "SHA-384 with ECDSA", false),
        SIGNATURE("\x2A\x86\x48\xCE\x3D\x04\x03\x04", "SHA-512 with ECDSA", false),
        SIGNATURE("\x2B\x65\x70", "Ed25519", false),
#undef SIGNATURE
    };
    Der oid;

    snprintf(out->signature, sizeof out->signature, "Not recognised");
    if (!expect(&algorithm, TAG_OID, &oid))
        return;
    for (size_t i = 0; i < sizeof known / sizeof known[0]; i++) {
        if (!is_oid(oid, known[i].oid, known[i].length))
            continue;
        snprintf(out->signature, sizeof out->signature, "%s", known[i].name);
        out->weak_signature = known[i].weak;
    }
}

static unsigned count_bits(Der number)
{
    while (number.left > 0 && number.p[0] == 0) {
        number.p++;
        number.left--;
    }
    if (number.left == 0)
        return 0;
    unsigned bits = (unsigned)number.left * 8;
    for (uint8_t top = number.p[0]; !(top & 0x80); top = (uint8_t)(top << 1))
        bits--;
    return bits;
}

static void read_key(Der info, Certificate *out)
{
    Der algorithm, oid, curve, bits, numbers, modulus;

    snprintf(out->key, sizeof out->key, "Not recognised");
    if (!expect(&info, TAG_SEQUENCE, &algorithm) || !expect(&algorithm, TAG_OID, &oid) ||
        !expect(&info, TAG_BITS, &bits) || bits.left < 1)
        return;
    if (IS_OID(oid, "\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01")) {
        bits.p++; /* how many bits at the end are unused: none */
        bits.left--;
        if (!expect(&bits, TAG_SEQUENCE, &numbers) || !expect(&numbers, TAG_INTEGER, &modulus))
            return;
        unsigned size = count_bits(modulus);
        snprintf(out->key, sizeof out->key, "RSA %u", size);
        out->weak_key = size < 2048;
    } else if (IS_OID(oid, "\x2A\x86\x48\xCE\x3D\x02\x01")) {
        const char *name = "Elliptic curve";
        if (expect(&algorithm, TAG_OID, &curve)) {
            if (IS_OID(curve, "\x2A\x86\x48\xCE\x3D\x03\x01\x07"))
                name = "Elliptic curve P-256";
            else if (IS_OID(curve, "\x2B\x81\x04\x00\x22"))
                name = "Elliptic curve P-384";
            else if (IS_OID(curve, "\x2B\x81\x04\x00\x23"))
                name = "Elliptic curve P-521";
        }
        snprintf(out->key, sizeof out->key, "%s", name);
    } else if (IS_OID(oid, "\x2B\x65\x70")) {
        snprintf(out->key, sizeof out->key, "Ed25519");
    }
}

/* ---- The certificate ---- */

bool certificate_read(const uint8_t *der, size_t length, Certificate *out)
{
    Der in = {der, length}, whole, body, part, algorithm, issuer, dates, subject, key;
    uint8_t tag;

    memset(out, 0, sizeof *out);
    if (!expect(&in, TAG_SEQUENCE, &whole) || !expect(&whole, TAG_SEQUENCE, &body) ||
        !expect(&whole, TAG_SEQUENCE, &algorithm))
        return false;
    /* The version is left out of the oldest kind; the serial number follows it. */
    if (!next(&body, &tag, &part) ||
        (tag == TAG_VERSION && !expect(&body, TAG_INTEGER, &part)) ||
        !expect(&body, TAG_SEQUENCE, &part) || !expect(&body, TAG_SEQUENCE, &issuer) ||
        !expect(&body, TAG_SEQUENCE, &dates) || !expect(&body, TAG_SEQUENCE, &subject) ||
        !expect(&body, TAG_SEQUENCE, &key))
        return false;
    if (!read_time(&dates, &out->not_before) || !read_time(&dates, &out->not_after))
        return false;
    read_signature(algorithm, out);
    read_name(issuer, true, out->issuer, sizeof out->issuer);
    read_name(subject, false, out->subject, sizeof out->subject);
    out->self_issued = issuer.left == subject.left &&
                       memcmp(issuer.p, subject.p, issuer.left) == 0;
    read_key(key, out);
    while (next(&body, &tag, &part))
        if (tag == TAG_EXTENSIONS)
            read_extensions(part, out);
    return true;
}
