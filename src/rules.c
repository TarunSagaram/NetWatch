#include "net.h" /* first, because Windows needs its socket header early */

#include "rules.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECOND INT64_C(1000000)
#define PAYLOAD_MAX 65535
#define CONTENT_MAX 256   /* bytes in one content */
#define CONTENTS_MAX 16   /* in one rule */
#define ITEMS_MAX 256     /* addresses or ports in one list */
#define VARIABLES_MAX 64
#define NESTING_MAX 8
#define PROBLEMS_MAX 100
#define WAYS 8
#define COUNTER_BUCKETS 512
#define FLOW_BUCKETS 2048
#define FLOW_IDLE (120 * SECOND)

/* IPv4 addresses are kept as ::ffff:a.b.c.d, so one comparison does for both. */
typedef struct {
    bool negated;
    uint8_t net[16]; /* addresses */
    int bits;
    uint16_t first, last; /* ports */
} Item;

/* Matches if any plain item does, or there is none, and no negated item does. */
typedef struct {
    Item *items;
    size_t n;
    bool has_plain;
} List;

/* "x < 5" and the like. Both ends belong to the range. */
typedef struct {
    bool used, inverted;
    int low, high;
} Range;

typedef struct {
    uint8_t bytes[CONTENT_MAX]; /* in lower case with nocase */
    int length;
    bool negated, nocase;
    bool has_offset, has_depth, has_distance, has_within;
    int offset, depth, distance, within;
} Content;

typedef enum { RATE_NONE, RATE_DETECTION, RATE_LIMIT, RATE_THRESHOLD, RATE_BOTH } Rate;
typedef enum { FLAGS_ANY, FLAGS_EXACT, FLAGS_ALL, FLAGS_SOME, FLAGS_NOT } FlagTest;
typedef enum { SIDE_ANY, SIDE_CLIENT, SIDE_SERVER } Side;

typedef struct {
    RuleName name;
    Protocol protocol; /* PROTO_OTHER_IP stands for all of IP */
    List from, from_ports, to, to_ports;
    bool both_ways;

    Content *contents;
    int content_count;
    bool relative; /* some content depends on where the one before it was found */
    FlagTest flag_test;
    uint8_t flags, flags_ignored;
    Range size, icmp_type, icmp_code;
    bool has_flow, established, not_established;
    Side sender;
    Rate rate;
    bool by_target;
    int count, seconds;
} Rule;

typedef struct {
    char *name, *value;
} Variable;

/* How often a rule matched for one address. */
typedef struct {
    int rule; /* 0 if unused, else its index plus 1 */
    uint8_t address[16];
    int64_t start, last;
    int count;
} Counter;

typedef struct {
    uint8_t client[16], server[16];
    uint16_t client_port, server_port;
    enum { FLOW_NONE, FLOW_ASKED, FLOW_ANSWERED, FLOW_ESTABLISHED } state;
    bool closing;
    int64_t last;
} Flow;

struct RuleSet {
    Rule *rules;
    size_t count;
    RuleProblem *problems;
    size_t problem_count;
    char filter[64];
    bool uses_flow;

    Counter counters[COUNTER_BUCKETS][WAYS];
    Flow flows[FLOW_BUCKETS][WAYS];

    /* Work space for matching contents that depend on each other */
    bool ends[PAYLOAD_MAX + 1], found[PAYLOAD_MAX + 1];
    uint32_t sums[PAYLOAD_MAX + 2];
};

/* ---- Reading: helpers ---- */

typedef struct {
    RuleSet *set;
    Variable variables[VARIABLES_MAX];
    int variable_count;
    int line;
    bool failed; /* the line being read has a problem */
    bool no_memory;
} Reader;

static bool fail(Reader *r, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* Only the first problem of a line is reported. Always returns false. */
static bool fail(Reader *r, const char *fmt, ...)
{
    if (r->failed)
        return false;
    r->failed = true;
    if (r->set->problem_count == PROBLEMS_MAX)
        return false;
    RuleProblem *p = &r->set->problems[r->set->problem_count++];
    va_list args;
    va_start(args, fmt);
    vsnprintf(p->text, sizeof p->text, fmt, args);
    va_end(args);
    /* Do not leave half of a multi-byte character at the end. */
    size_t n = strlen(p->text);
    if (n == sizeof p->text - 1) {
        while (n > 0 && ((uint8_t)p->text[n - 1] & 0xC0) == 0x80)
            n--;
        if (n > 0 && (uint8_t)p->text[n - 1] >= 0xC0)
            n--;
        p->text[n] = '\0';
    }
    p->line = r->line;
    return false;
}

static bool out_of_memory(Reader *r)
{
    r->no_memory = true;
    return fail(r, "Not enough memory.");
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static char *trim(char *s)
{
    while (is_space(*s))
        s++;
    size_t n = strlen(s);
    while (n > 0 && is_space(s[n - 1]))
        s[--n] = '\0';
    return s;
}

/* Cuts the text before the first separator off *rest and returns it. */
static char *next_part(char **rest, char separator)
{
    char *part = *rest;
    if (!part)
        return NULL;
    char *end = strchr(part, separator);
    *rest = end ? end + 1 : NULL;
    if (end)
        *end = '\0';
    return trim(part);
}

static bool read_number(const char *s, long low, long high, long *out)
{
    char *end;
    if (!isdigit((uint8_t)s[*s == '-']))
        return false;
    long long value = strtoll(s, &end, 10);
    if (*end || value < low || value > high)
        return false;
    *out = (long)value;
    return true;
}

static bool number_option(Reader *r, const char *name, const char *value, int low, int high,
                          int *out)
{
    long n;
    if (!value || !read_number(value, low, high, &n))
        return fail(r, "%s needs a number from %d to %d.", name, low, high);
    *out = (int)n;
    return true;
}

/* ---- Reading: addresses and ports ---- */

static const char *find_variable(const Reader *r, const char *name)
{
    /* The last definition counts, as in Snort. */
    for (int i = r->variable_count; i-- > 0;)
        if (!strcmp(r->variables[i].name, name))
            return r->variables[i].value;
    /* The usual private networks, unless the user says otherwise. */
    if (!strcmp(name, "HOME_NET"))
        return "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,127.0.0.0/8,"
               "::1,fe80::/10,fc00::/7]";
    if (!strcmp(name, "EXTERNAL_NET"))
        return "!$HOME_NET";
    return NULL;
}

static bool to_bytes(const char *text, uint8_t out[16])
{
    static const uint8_t mapped[12] = {[10] = 0xFF, [11] = 0xFF};
    memcpy(out, mapped, sizeof mapped);
    return inet_pton(AF_INET, text, out + 12) == 1 || inet_pton(AF_INET6, text, out) == 1;
}

static bool read_address(Reader *r, char *text, Item *item)
{
    char *slash = strchr(text, '/');
    long bits;

    if (!strcmp(text, "any"))
        return true; /* no bits have to match */
    if (slash)
        *slash = '\0';
    bool ok = to_bytes(text, item->net);
    bool v4 = !strchr(text, ':');
    if (slash)
        *slash = '/';
    if (!ok)
        return fail(r, "\"%s\" is not an address. Write one like 192.168.1.10 or 192.168.1.0/24.",
                    text);
    bits = v4 ? 32 : 128;
    if (slash && !read_number(slash + 1, 0, bits, &bits))
        return fail(r, "\"%s\" is not a network. The number after / goes up to %ld.", text, bits);
    item->bits = (int)bits + (v4 ? 96 : 0);
    return true;
}

static bool read_port(Reader *r, char *text, Item *item)
{
    long first = 0, last = 65535;
    char *colon = strchr(text, ':');
    bool ok = true;

    if (strcmp(text, "any")) {
        if (colon)
            *colon = '\0';
        if (!colon || text[0])
            ok = read_number(text, 0, 65535, &first);
        if (!colon)
            last = first;
        else if (colon[1])
            ok = ok && read_number(colon + 1, 0, 65535, &last);
        else
            ok = ok && text[0];
        if (colon)
            *colon = ':';
    }
    if (!ok || first > last)
        return fail(r, "\"%s\" is not a port. Write one like 80, a range like 1:1024, or any.", text);
    item->first = (uint16_t)first;
    item->last = (uint16_t)last;
    return true;
}

/* Reads an item, a variable or a list in brackets, and moves *s past it. depth
 * counts the brackets around it. */
static bool read_items(Reader *r, List *list, const char **s, bool ports, bool negated, int depth,
                       int nesting)
{
    char text[64];
    size_t n = 0;

    if (nesting > NESTING_MAX)
        return fail(r, "This list or variable is nested too deeply.");
    while (is_space(**s))
        (*s)++;
    if (**s == '!') {
        /* "Not" inside inner brackets would need more than one flat list. */
        if (negated || depth > 1)
            return fail(r, "\"!\" cannot be used inside a list that is itself negated or inside "
                           "another list.");
        negated = true;
        (*s)++;
        while (is_space(**s))
            (*s)++;
    }
    if (**s == '[') {
        do {
            (*s)++;
            if (!read_items(r, list, s, ports, negated, depth + 1, nesting + 1))
                return false;
            while (is_space(**s))
                (*s)++;
        } while (**s == ',');
        if (**s != ']')
            return fail(r, "A list in [ ] is not closed.");
        (*s)++;
        return true;
    }

    while (**s && !is_space(**s) && !strchr(",[]()", **s)) {
        if (n == sizeof text - 1)
            return fail(r, "An address or port is too long.");
        text[n++] = *(*s)++;
    }
    text[n] = '\0';
    if (n == 0)
        return fail(r, ports ? "A port is missing." : "An address is missing.");
    if (text[0] == '$') {
        const char *value = find_variable(r, text + 1);
        if (!value)
            return fail(r, "%s is not defined. Add a line such as: %s %s %s", text,
                        ports ? "portvar" : "ipvar", text + 1, ports ? "[80,8080]" : "192.168.1.0/24");
        if (!read_items(r, list, &value, ports, negated, depth, nesting + 1))
            return false;
        while (is_space(*value))
            value++;
        return !*value || fail(r, "The value of %s has something extra after it.", text);
    }

    Item item = {.negated = negated};
    if (negated && !strcmp(text, "any"))
        return fail(r, "\"!any\" would never match.");
    if (!(ports ? read_port(r, text, &item) : read_address(r, text, &item)))
        return false;
    if (list->n == ITEMS_MAX)
        return fail(r, "A list can have at most %d entries.", ITEMS_MAX);
    Item *grown = realloc(list->items, (list->n + 1) * sizeof *grown);
    if (!grown)
        return out_of_memory(r);
    list->items = grown;
    list->items[list->n++] = item;
    list->has_plain |= !negated;
    return true;
}

static bool read_list(Reader *r, List *list, const char **s, bool ports)
{
    if (!read_items(r, list, s, ports, false, 0, 0))
        return false;
    if (**s && !is_space(**s) && **s != '(')
        return fail(r, "Unexpected \"%c\" after %s.", **s, ports ? "a port" : "an address");
    return true;
}

static bool is_any(const List *ports)
{
    return ports->n == 1 && !ports->items[0].negated && ports->items[0].first == 0 &&
           ports->items[0].last == 65535;
}

/* ---- Reading: options ---- */

/* Snort 3's operators, and Snort 2's use of <> for a range. */
static bool read_range(Reader *r, const char *name, char *s, int max, Range *out)
{
    long a, b;
    char *op;
    bool ok = s != NULL;

    if (out->used)
        return fail(r, "%s is given twice.", name);
    *out = (Range){.used = true, .low = 0, .high = max};
    if (ok && ((op = strstr(s, "<=>")) || (op = strstr(s, "<>")))) {
        bool inclusive = op[1] == '=';
        *op = '\0';
        ok = read_number(trim(s), 0, max, &a) &&
             read_number(trim(op + (inclusive ? 3 : 2)), 0, max, &b);
        if (ok) {
            out->low = (int)a + !inclusive;
            out->high = (int)b - !inclusive;
            if (out->low > out->high)
                return fail(r, "Nothing lies in the range given for %s.", name);
        }
    } else if (ok) {
        char sign = strchr("<>!=", *s) ? *s : '=';
        if (*s && strchr("<>!=", *s))
            s++;
        bool equal = (sign == '<' || sign == '>') && *s == '=';
        ok = read_number(trim(s + equal), 0, max, &a);
        if (ok) {
            if (sign != '<')
                out->low = (int)a + (sign == '>' && !equal);
            if (sign != '>')
                out->high = (int)a - (sign == '<' && !equal);
            out->inverted = sign == '!';
            if (out->low > out->high)
                return fail(r, "Nothing lies in the range given for %s.", name);
        }
    }
    return ok || fail(r, "%s needs a number up to %d, such as 8, >8 or 8<=>16.", name, max);
}

/* Reads "text" and moves *s past it. With hex, |41 42| stands for bytes. */
static bool read_quoted(Reader *r, const char *name, char **s, bool hex, uint8_t *out, int size,
                        int *length)
{
    char *p = *s;
    bool in_hex = false;
    int n = 0;

    if (*p++ != '"')
        return fail(r, "%s needs text in double quotes.", name);
    for (; *p != '"'; p++) {
        int byte = (uint8_t)*p;
        if (!*p)
            return fail(r, "The text of %s has no closing quote.", name);
        if (hex && *p == '|') {
            in_hex = !in_hex;
            continue;
        }
        if (in_hex) {
            char digits[3] = {p[0], p[1], 0};
            if (is_space(*p))
                continue;
            if (!isxdigit((uint8_t)p[0]) || !isxdigit((uint8_t)p[1]))
                return fail(r, "Between | and |, %s needs pairs of hex digits, such as |0D 0A|.", name);
            byte = (int)strtol(digits, NULL, 16);
            p++;
        } else if (*p == '\\') {
            if (!p[1] || !strchr("\\\";:|", p[1]))
                return fail(r, "In %s, \\ can only come before \\ \" ; : or |.", name);
            byte = (uint8_t)*++p;
        }
        if (n == size)
            return fail(r, "The text of %s can be at most %d bytes long.", name, size);
        out[n++] = (uint8_t)byte;
    }
    if (in_hex)
        return fail(r, "A | in %s is not closed.", name);
    *length = n;
    *s = p + 1;
    return true;
}

/* nocase, offset and so on, which Snort 2 writes as options of their own and
 * Snort 3 after a comma. Returns false without a problem if name is none of them. */
static bool read_modifier(Reader *r, Content *c, const char *name, const char *value)
{
    struct { const char *name; bool *has; int *number; int low; } numbers[] = {
        {"offset", &c->has_offset, &c->offset, 0},
        {"depth", &c->has_depth, &c->depth, 1},
        {"distance", &c->has_distance, &c->distance, -PAYLOAD_MAX},
        {"within", &c->has_within, &c->within, 1},
    };
    if (!strcmp(name, "nocase") || !strcmp(name, "fast_pattern") || !strcmp(name, "rawbytes")) {
        c->nocase |= name[0] == 'n';
        return true; /* the other two change nothing here */
    }
    for (size_t i = 0; i < sizeof numbers / sizeof numbers[0]; i++) {
        if (strcmp(name, numbers[i].name))
            continue;
        if (*numbers[i].has)
            return fail(r, "%s is given twice for one content.", name);
        *numbers[i].has = true;
        return number_option(r, name, value, numbers[i].low, PAYLOAD_MAX, numbers[i].number);
    }
    return false;
}

static bool read_content(Reader *r, Rule *rule, char *s)
{
    if (rule->content_count == CONTENTS_MAX)
        return fail(r, "A rule can have at most %d contents.", CONTENTS_MAX);
    Content *grown = realloc(rule->contents, (size_t)(rule->content_count + 1) * sizeof *grown);
    if (!grown)
        return out_of_memory(r);
    rule->contents = grown;
    Content *c = &grown[rule->content_count++];
    memset(c, 0, sizeof *c);

    if (s && *s == '!') {
        c->negated = true;
        s = trim(s + 1);
    }
    if (!read_quoted(r, "content", &s, true, c->bytes, CONTENT_MAX, &c->length))
        return false;
    if (c->length == 0)
        return fail(r, "content is empty.");
    s = trim(s);
    if (!*s)
        return true;
    if (*s++ != ',')
        return fail(r, "Unexpected text after the closing quote of content.");
    for (char *part; (part = next_part(&s, ','));) {
        char *value = part + strcspn(part, " \t");
        if (*value)
            *value++ = '\0';
        if (!read_modifier(r, c, part, trim(value)))
            return fail(r, "\"%s\" after content is not supported.", part);
    }
    return true;
}

static bool finish_contents(Reader *r, Rule *rule)
{
    for (int i = 0; i < rule->content_count; i++) {
        Content *c = &rule->contents[i];
        if ((c->has_offset || c->has_depth) && (c->has_distance || c->has_within))
            return fail(r, "One content cannot combine offset or depth with distance or within.");
        if ((c->has_depth && c->depth < c->length) || (c->has_within && c->within < c->length))
            return fail(r, "%s is smaller than the content's %d bytes, so it would never fit.",
                        c->has_depth ? "depth" : "within", c->length);
        rule->relative |= c->has_distance || c->has_within;
        for (int j = 0; c->nocase && j < c->length; j++)
            if (c->bytes[j] >= 'A' && c->bytes[j] <= 'Z')
                c->bytes[j] |= 0x20;
    }
    return true;
}

static bool read_flags(Reader *r, Rule *rule, char *s)
{
    static const char letters[] = "FSRPAU"; /* in the order of their bits */
    char *mask = s, *tested = next_part(&mask, ',');
    bool none = false;

    if (rule->flag_test != FLAGS_ANY)
        return fail(r, "flags is given twice.");
    rule->flag_test = FLAGS_EXACT;
    for (; tested && *tested; tested++) {
        const char *at = strchr(letters, toupper((uint8_t)*tested));
        if (at)
            rule->flags |= (uint8_t)(1u << (at - letters));
        else if (*tested == '0')
            none = true;
        else if (strchr("+*!", *tested) && rule->flag_test == FLAGS_EXACT)
            rule->flag_test = *tested == '+' ? FLAGS_ALL : *tested == '*' ? FLAGS_SOME : FLAGS_NOT;
        else
            return fail(r, "\"%c\" in flags is not supported. Use the letters F S R P A U, or 0, "
                           "with + * or !.", *tested);
    }
    if (none == (rule->flags != 0) || (none && rule->flag_test != FLAGS_EXACT))
        return fail(r, "flags needs letters such as S or SA, or 0 alone for no flags.");
    for (mask = mask ? trim(mask) : NULL; mask && *mask; mask++) {
        const char *at = strchr(letters, toupper((uint8_t)*mask));
        if (at)
            rule->flags_ignored |= (uint8_t)(1u << (at - letters));
        else if (!strchr("CE12", toupper((uint8_t)*mask))) /* always ignored */
            return fail(r, "\"%c\" is not a flag that can be ignored.", *mask);
    }
    if (rule->flags & rule->flags_ignored)
        return fail(r, "flags both tests and ignores the same flag.");
    return true;
}

static bool read_flow(Reader *r, Rule *rule, char *s)
{
    bool state = false;
    if (rule->has_flow)
        return fail(r, "flow is given twice.");
    rule->has_flow = true;
    if (!s || !*s)
        return fail(r, "flow needs a value, such as to_server,established.");
    for (char *part; (part = next_part(&s, ','));) {
        bool client = !strcmp(part, "to_server") || !strcmp(part, "from_client");
        bool server = !strcmp(part, "to_client") || !strcmp(part, "from_server");
        if (client || server) {
            if (rule->sender != SIDE_ANY)
                return fail(r, "flow names a direction twice.");
            rule->sender = client ? SIDE_CLIENT : SIDE_SERVER;
            continue;
        }
        rule->established |= !strcmp(part, "established");
        rule->not_established |= !strcmp(part, "not_established");
        if (strcmp(part, "established") && strcmp(part, "not_established") &&
            strcmp(part, "stateless"))
            return fail(r, "\"%s\" in flow is not supported.", part);
        if (state)
            return fail(r, "flow names a state twice.");
        state = true;
    }
    if (!rule->established && !rule->not_established && rule->sender == SIDE_ANY)
        rule->has_flow = false; /* only "stateless", which asks for nothing */
    return true;
}

static bool read_rate(Reader *r, Rule *rule, const char *name, char *s)
{
    bool detection = !strcmp(name, "detection_filter"), track = false;
    if (rule->rate != RATE_NONE)
        return fail(r, "A rule can have only one detection_filter or threshold.");
    for (char *part; (part = next_part(&s, ','));) {
        char *value = part + strcspn(part, " \t");
        if (*value)
            *value++ = '\0';
        value = trim(value);
        if (!strcmp(part, "track") && (!strcmp(value, "by_src") || !strcmp(value, "by_dst"))) {
            track = true;
            rule->by_target = value[3] == 'd';
        } else if (!strcmp(part, "count")) {
            if (!number_option(r, "count", value, 1, 1000000, &rule->count))
                return false;
        } else if (!strcmp(part, "seconds")) {
            if (!number_option(r, "seconds", value, 1, 86400, &rule->seconds))
                return false;
        } else if (!detection && !strcmp(part, "type") && !strcmp(value, "limit")) {
            rule->rate = RATE_LIMIT;
        } else if (!detection && !strcmp(part, "type") && !strcmp(value, "threshold")) {
            rule->rate = RATE_THRESHOLD;
        } else if (!detection && !strcmp(part, "type") && !strcmp(value, "both")) {
            rule->rate = RATE_BOTH;
        } else {
            return fail(r, "\"%s %s\" in %s is not supported.", part, value, name);
        }
    }
    if (detection)
        rule->rate = RATE_DETECTION;
    if (!track || !rule->count || !rule->seconds || rule->rate == RATE_NONE)
        return fail(r, "%s must look like this: %strack by_src, count 5, seconds 60", name,
                    detection ? "" : "type threshold, ");
    return true;
}

static bool read_option(Reader *r, Rule *rule, char *option)
{
    /* These describe the rule to people or other programs and match nothing. */
    static const char *const ignored[] = {"rev", "gid", "priority", "classtype", "reference",
                                          "metadata"};
    char *value = strchr(option, ':');
    if (value) {
        *value++ = '\0';
        value = trim(value);
    }
    char *name = trim(option);
    int length;

    if (!strcmp(name, "msg")) {
        char *s = value ? value : name + strlen(name);
        if (rule->name.message[0])
            return fail(r, "msg is given twice.");
        if (!read_quoted(r, "msg", &s, false, (uint8_t *)rule->name.message, RULE_MESSAGE_LEN - 1,
                         &length))
            return false;
        rule->name.message[length] = '\0';
        return !*trim(s) || fail(r, "Unexpected text after the closing quote of msg.");
    }
    if (!strcmp(name, "sid")) {
        long sid;
        if (rule->name.sid)
            return fail(r, "sid is given twice.");
        if (!value || !read_number(value, 1, 2000000000, &sid))
            return fail(r, "sid needs a whole number, such as %d.", RULE_FIRST_SID);
        rule->name.sid = (uint32_t)sid;
        return true;
    }
    for (size_t i = 0; i < sizeof ignored / sizeof ignored[0]; i++)
        if (!strcmp(name, ignored[i]))
            return true;
    if (!strcmp(name, "content"))
        return read_content(r, rule, value ? value : name + strlen(name));
    if (!strcmp(name, "dsize"))
        return read_range(r, name, value, PAYLOAD_MAX, &rule->size);

    bool icmp = !strcmp(name, "itype") || !strcmp(name, "icode");
    bool tcp = !strcmp(name, "flags") || !strcmp(name, "flow");
    if ((icmp && rule->protocol != PROTO_ICMP) || (tcp && rule->protocol != PROTO_TCP))
        return fail(r, "%s only works in %s rules.", name, icmp ? "icmp" : "tcp");
    if (icmp)
        return read_range(r, name, value, 255, name[1] == 't' ? &rule->icmp_type : &rule->icmp_code);
    if (tcp)
        return name[2] == 'a' ? read_flags(r, rule, value) : read_flow(r, rule, value);
    if (!strcmp(name, "detection_filter") || !strcmp(name, "threshold"))
        return read_rate(r, rule, name, value);

    if (rule->content_count > 0) {
        if (read_modifier(r, &rule->contents[rule->content_count - 1], name, value))
            return true;
    } else {
        Content none = {0};
        if (read_modifier(r, &none, name, value))
            return fail(r, "%s must come after a content.", name);
    }
    return fail(r, "\"%s\" is not supported by NetWatch.", name);
}

/* Cuts the options at each ; that is not inside quotes. */
static bool read_options(Reader *r, Rule *rule, char *s)
{
    while (*(s = trim(s))) {
        bool quoted = false;
        char *end = s;
        for (; *end && (quoted || *end != ';'); end++) {
            if (*end == '\\' && end[1])
                end++;
            else if (*end == '"')
                quoted = !quoted;
        }
        if (!*end)
            return fail(r, quoted ? "A quote is not closed."
                                  : "Every option must end with ; including the last one.");
        *end = '\0';
        char *option = trim(s);
        if (*option && !read_option(r, rule, option))
            return false;
        s = end + 1;
    }
    return finish_contents(r, rule);
}

/* ---- Reading: whole lines ---- */

static void free_rule(Rule *rule)
{
    free(rule->from.items);
    free(rule->from_ports.items);
    free(rule->to.items);
    free(rule->to_ports.items);
    free(rule->contents);
}

static bool read_word(const char **s, char *out, size_t size)
{
    size_t n = 0;
    while (is_space(**s))
        (*s)++;
    while (**s && !is_space(**s) && **s != '(') {
        if (n < size - 1)
            out[n++] = **s;
        (*s)++;
    }
    out[n] = '\0';
    return n > 0;
}

static bool read_rule(Reader *r, Rule *rule, char *line)
{
    static const struct { const char *name; Protocol protocol; } protocols[] = {
        {"tcp", PROTO_TCP}, {"udp", PROTO_UDP}, {"icmp", PROTO_ICMP}, {"ip", PROTO_OTHER_IP}};
    static const char *const actions[] = {"block", "drop", "sdrop", "reject", "log", "pass",
                                          "activate", "dynamic", "react", "rewrite"};
    const char *s = line;
    char word[32];

    read_word(&s, word, sizeof word);
    if (strcmp(word, "alert")) {
        for (size_t i = 0; i < sizeof actions / sizeof actions[0]; i++)
            if (!strcmp(word, actions[i]))
                return fail(r, "NetWatch only warns, so rules must begin with alert, not %s.", word);
        return fail(r, "A rule must begin with alert.");
    }
    read_word(&s, word, sizeof word);
    for (size_t i = 0; i < sizeof protocols / sizeof protocols[0]; i++)
        if (!strcmp(word, protocols[i].name))
            rule->protocol = protocols[i].protocol;
    if (rule->protocol == PROTO_UNKNOWN)
        return fail(r, "After alert, write tcp, udp, icmp or ip.");

    if (!read_list(r, &rule->from, &s, false) || !read_list(r, &rule->from_ports, &s, true))
        return false;
    read_word(&s, word, sizeof word);
    rule->both_ways = !strcmp(word, "<>");
    if (!rule->both_ways && strcmp(word, "->"))
        return fail(r, "Between the two sides, write -> or <>.");
    if (!read_list(r, &rule->to, &s, false) || !read_list(r, &rule->to_ports, &s, true))
        return false;
    if (rule->protocol != PROTO_TCP && rule->protocol != PROTO_UDP &&
        (!is_any(&rule->from_ports) || !is_any(&rule->to_ports)))
        return fail(r, "Only tcp and udp have ports. Write any for the ports here.");

    char *options = trim(line + (s - line));
    size_t n = strlen(options);
    if (n < 2 || options[0] != '(' || options[n - 1] != ')')
        return fail(r, "After the ports, a rule needs its options in ( ).");
    options[n - 1] = '\0';
    if (!read_options(r, rule, options + 1))
        return false;
    if (!rule->name.sid)
        return fail(r, "The rule needs a number of its own, such as sid:%u;",
                    (unsigned)rules_next_sid(r->set));
    for (size_t i = 0; i < r->set->count; i++)
        if (r->set->rules[i].name.sid == rule->name.sid)
            return fail(r, "Another rule already has sid %u.", (unsigned)rule->name.sid);
    return true;
}

static bool read_variable(Reader *r, char *line)
{
    char *name = trim(line + strcspn(line, " \t"));
    char *value = name + strcspn(name, " \t");
    if (*value)
        *value++ = '\0';
    value = trim(value);
    if (!*name || !*value)
        return fail(r, "Write a variable like this: ipvar HOME_NET 192.168.1.0/24");
    if (name[strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")])
        return fail(r, "A variable's name can only have letters, digits and _.");
    if (r->variable_count == VARIABLES_MAX)
        return fail(r, "There can be at most %d variables.", VARIABLES_MAX);
    Variable *v = &r->variables[r->variable_count];
    v->name = strdup(name);
    v->value = strdup(value);
    r->variable_count++; /* now, so that both are freed */
    return (v->name && v->value) || out_of_memory(r);
}

static void read_line(Reader *r, char *line)
{
    size_t word = strcspn(line, " \t");
    r->failed = false;
    if (!*line || *line == '#')
        return;
    if ((word == 3 && !strncmp(line, "var", 3)) || (word == 5 && !strncmp(line, "ipvar", 5)) ||
        (word == 7 && !strncmp(line, "portvar", 7))) {
        read_variable(r, line);
        return;
    }
    if (r->set->count == RULES_MAX) {
        fail(r, "Only the first %d rules are used.", RULES_MAX);
        return;
    }
    Rule *rule = &r->set->rules[r->set->count];
    memset(rule, 0, sizeof *rule);
    if (read_rule(r, rule, line))
        r->set->count++;
    else
        free_rule(rule);
}

static void make_filter(RuleSet *set)
{
    bool tcp = false, udp = false, icmp = false, ip = false;
    for (size_t i = 0; i < set->count; i++) {
        Protocol p = set->rules[i].protocol;
        tcp |= p == PROTO_TCP;
        udp |= p == PROTO_UDP;
        icmp |= p == PROTO_ICMP;
        ip |= p == PROTO_OTHER_IP;
        set->uses_flow |= set->rules[i].has_flow;
    }
    if (ip)
        snprintf(set->filter, sizeof set->filter, "ip or ip6");
    else
        snprintf(set->filter, sizeof set->filter, "%s%s%s%s%s", tcp ? "tcp" : "",
                 tcp && (udp || icmp) ? " or " : "", udp ? "udp" : "", udp && icmp ? " or " : "",
                 icmp ? "icmp or icmp6" : "");
}

RuleSet *rules_read(const char *text)
{
    RuleSet *set = calloc(1, sizeof *set);
    Reader reader = {.set = set, .line = 1};
    char *copy = strdup(text);

    if (set) {
        set->rules = calloc(RULES_MAX, sizeof *set->rules);
        set->problems = calloc(PROBLEMS_MAX, sizeof *set->problems);
    }
    if (!set || !copy || !set->rules || !set->problems) {
        free(copy);
        rules_free(set);
        return NULL;
    }
    for (char *line = copy, *next; line; line = next) {
        int lines = 1;
        char *end = strchr(line, '\n');
        /* A line that ends with \ goes on in the next one. */
        while (end) {
            char *last = end > line && end[-1] == '\r' ? end - 1 : end;
            if (last == line || last[-1] != '\\' || *line == '#')
                break;
            memset(last - 1, ' ', (size_t)(end - last) + 2);
            end = strchr(end, '\n');
            lines++;
        }
        next = end ? end + 1 : NULL;
        if (end)
            *end = '\0';
        read_line(&reader, trim(line));
        reader.line += lines;
    }
    for (int i = 0; i < reader.variable_count; i++) {
        free(reader.variables[i].name);
        free(reader.variables[i].value);
    }
    free(copy);
    if (reader.no_memory) {
        rules_free(set);
        return NULL;
    }
    make_filter(set);
    return set;
}

void rules_free(RuleSet *set)
{
    if (!set)
        return;
    for (size_t i = 0; i < set->count; i++)
        free_rule(&set->rules[i]);
    free(set->rules);
    free(set->problems);
    free(set);
}

size_t rules_count(const RuleSet *set) { return set->count; }
size_t rules_problem_count(const RuleSet *set) { return set->problem_count; }
const RuleProblem *rules_problem(const RuleSet *set, size_t index) { return &set->problems[index]; }
const char *rules_filter(const RuleSet *set) { return set->filter; }

uint32_t rules_next_sid(const RuleSet *set)
{
    uint32_t next = RULE_FIRST_SID;
    for (size_t i = 0; i < set->count; i++)
        if (set->rules[i].name.sid >= next)
            next = set->rules[i].name.sid + 1;
    return next;
}

/* ---- Matching ---- */

/* The packet at hand, with its addresses in binary. */
typedef struct {
    const PacketInfo *info;
    uint8_t src[16], dst[16];
    const uint8_t *payload;
    int length;
    const Flow *flow;
    bool from_client;
} Packet;

static bool same_net(const uint8_t *a, const uint8_t *b, int bits)
{
    int bytes = bits / 8, rest = bits % 8;
    return !memcmp(a, b, (size_t)bytes) && (!rest || (a[bytes] ^ b[bytes]) >> (8 - rest) == 0);
}

static bool address_in(const List *list, const uint8_t *address)
{
    bool matched = !list->has_plain;
    for (size_t i = 0; i < list->n; i++) {
        const Item *item = &list->items[i];
        if ((matched && !item->negated) || !same_net(item->net, address, item->bits))
            continue;
        if (item->negated)
            return false;
        matched = true;
    }
    return matched;
}

static bool port_in(const List *list, uint16_t port)
{
    bool matched = !list->has_plain;
    for (size_t i = 0; i < list->n; i++) {
        const Item *item = &list->items[i];
        if (port < item->first || port > item->last)
            continue;
        if (item->negated)
            return false;
        matched = true;
    }
    return matched;
}

static bool in_range(const Range *range, int value)
{
    return !range->used || (value >= range->low && value <= range->high) != range->inverted;
}

/* Ports first, because they rule out most packets at the least cost. */
static bool sides_match(const Rule *rule, const Packet *p, bool reversed)
{
    const PacketInfo *info = p->info;
    uint16_t from = reversed ? info->dst_port : info->src_port;
    uint16_t to = reversed ? info->src_port : info->dst_port;
    return port_in(&rule->from_ports, from) && port_in(&rule->to_ports, to) &&
           address_in(&rule->from, reversed ? p->dst : p->src) &&
           address_in(&rule->to, reversed ? p->src : p->dst);
}

static bool flags_match(const Rule *rule, uint8_t flags)
{
    flags &= (uint8_t)~rule->flags_ignored;
    switch (rule->flag_test) {
    case FLAGS_EXACT: return flags == rule->flags;
    case FLAGS_ALL: return (flags & rule->flags) == rule->flags;
    case FLAGS_SOME: return (flags & rule->flags) != 0;
    case FLAGS_NOT: return (flags & rule->flags) == 0;
    case FLAGS_ANY: break;
    }
    return true;
}

static bool flow_match(const Rule *rule, const Packet *p)
{
    if (!rule->has_flow)
        return true;
    if (!p->flow)
        return false;
    bool established = p->flow->state == FLOW_ESTABLISHED;
    return !(rule->established && !established) && !(rule->not_established && established) &&
           !(rule->sender != SIDE_ANY && (rule->sender == SIDE_CLIENT) != p->from_client);
}

static uint8_t lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? c | 0x20 : c;
}

/* The first place from low to high where the content starts, or -1. */
static int find(const Packet *p, const Content *c, int low, int high)
{
    if (high > p->length - c->length)
        high = p->length - c->length;
    for (int at = low; at <= high; at++) {
        if (c->nocase) {
            int i = 0;
            while (i < c->length && lower(p->payload[at + i]) == c->bytes[i])
                i++;
            if (i == c->length)
                return at;
            continue;
        }
        const uint8_t *next = memchr(p->payload + at, c->bytes[0], (size_t)(high - at) + 1);
        if (!next)
            return -1;
        at = (int)(next - p->payload);
        if (!memcmp(next, c->bytes, (size_t)c->length))
            return at;
    }
    return -1;
}

/* Where a content that does not depend on another one may start */
static void own_window(const Content *c, int *low, int *high)
{
    *low = c->offset;
    *high = c->has_depth ? c->offset + c->depth - c->length : PAYLOAD_MAX;
}

/* How many of the flags from low to high are set. sums[i] counts those before i. */
static uint32_t count_between(const uint32_t *sums, int low, int high, int size)
{
    if (low < 0)
        low = 0;
    if (high >= size)
        high = size - 1;
    return low > high ? 0 : sums[high + 1] - sums[low];
}

static void add_up(uint32_t *sums, const bool *flags, int size)
{
    sums[0] = 0;
    for (int i = 0; i < size; i++)
        sums[i + 1] = sums[i] + flags[i];
}

/* A content can occur many times, and only one of the places may suit the next
 * content. Trying them one after another could take forever on a packet made for
 * that, so this keeps the set of all places where the previous match can end. */
static bool follow_contents(RuleSet *set, const Rule *rule, const Packet *p)
{
    int size = p->length + 1;
    memset(set->ends, 0, (size_t)size);
    set->ends[0] = true;

    for (int i = 0; i < rule->content_count; i++) {
        const Content *c = &rule->contents[i];
        bool relative = c->has_distance || c->has_within, any = false;
        int low, high;
        own_window(c, &low, &high);
        if (!relative && c->negated)
            continue; /* checked before */

        memset(set->found, 0, (size_t)size);
        for (int at = low; (at = find(p, c, at, high)) >= 0; at++)
            set->found[at] = true;
        if (relative && c->negated) {
            add_up(set->sums, set->found, size);
            for (int end = 0; end < size; end++) {
                int from = end + c->distance;
                int to = c->has_within ? from + c->within - c->length : PAYLOAD_MAX;
                if (set->ends[end] && count_between(set->sums, from, to, size) > 0)
                    set->ends[end] = false;
                any |= set->ends[end];
            }
        } else {
            if (relative)
                add_up(set->sums, set->ends, size);
            memset(set->ends, 0, (size_t)size);
            for (int at = 0; at + c->length < size; at++) {
                int latest = at - c->distance;
                int earliest = c->has_within ? latest + c->length - c->within : 0;
                if (set->found[at] &&
                    (!relative || count_between(set->sums, earliest, latest, size) > 0))
                    any = set->ends[at + c->length] = true;
            }
        }
        if (!any)
            return false;
    }
    return true;
}

static bool contents_match(RuleSet *set, const Rule *rule, const Packet *p)
{
    if (rule->content_count == 0)
        return true;
    if (p->length == 0)
        return false;
    for (int i = 0; i < rule->content_count; i++) {
        const Content *c = &rule->contents[i];
        int low, high;
        own_window(c, &low, &high);
        if ((c->has_distance || c->has_within) && c->negated)
            continue;
        if ((find(p, c, low, high) >= 0) == c->negated)
            return false;
    }
    return !rule->relative || follow_contents(set, rule, p);
}

static uint32_t hash(uint32_t h, const uint8_t *p, size_t n)
{
    while (n--)
        h = (h ^ *p++) * 16777619u;
    h ^= h >> 15;
    h *= 2246822519u;
    return h ^ h >> 13;
}

/* Counting starts with the first match and starts over once the time is up. */
static bool rate_allows(RuleSet *set, int index, const Packet *p, int64_t now)
{
    const Rule *rule = &set->rules[index];
    if (rule->rate == RATE_NONE)
        return true;

    const uint8_t *address = rule->by_target ? p->dst : p->src;
    Counter *bucket = set->counters[hash((uint32_t)index, address, 16) % COUNTER_BUCKETS];
    Counter *counter = NULL, *worst = NULL;
    for (int i = 0; i < WAYS && !counter; i++) {
        Counter *c = &bucket[i];
        if (c->rule && now - c->start >= set->rules[c->rule - 1].seconds * SECOND)
            c->rule = 0;
        if (c->rule == index + 1 && !memcmp(c->address, address, 16))
            counter = c;
        /* Throwaway addresses must not push out one that has matched often. */
        else if (!worst || (worst->rule && (!c->rule || c->count < worst->count ||
                                            (c->count == worst->count && c->last < worst->last))))
            worst = c;
    }
    if (!counter) {
        counter = worst;
        *counter = (Counter){.rule = index + 1, .start = now};
        memcpy(counter->address, address, 16);
    }
    counter->last = now;
    if (counter->count < INT32_MAX)
        counter->count++;

    switch (rule->rate) {
    case RATE_DETECTION: return counter->count > rule->count;
    case RATE_LIMIT: return counter->count <= rule->count;
    case RATE_BOTH: return counter->count == rule->count;
    case RATE_THRESHOLD: return counter->count % rule->count == 0;
    case RATE_NONE: break;
    }
    return true;
}

/* ---- TCP connections ---- */

static bool is_flow(const Flow *f, const uint8_t *client, uint16_t client_port,
                    const uint8_t *server, uint16_t server_port)
{
    return f->state != FLOW_NONE && f->client_port == client_port &&
           f->server_port == server_port && !memcmp(f->client, client, 16) &&
           !memcmp(f->server, server, 16);
}

/* Finds the packet's connection. Only its start shows which side is the client, so
 * connections that were open before watching began stay unknown. */
static void follow_flow(RuleSet *set, Packet *p, int64_t now)
{
    const PacketInfo *info = p->info;
    uint32_t a = hash(info->src_port, p->src, 16), b = hash(info->dst_port, p->dst, 16);
    Flow *bucket = set->flows[(a ^ b) % FLOW_BUCKETS]; /* the same both ways */
    Flow *flow = NULL, *worst = &bucket[0];
    uint8_t flags = info->tcp_flags;

    for (int i = 0; i < WAYS && !flow; i++) {
        Flow *f = &bucket[i];
        p->from_client = is_flow(f, p->src, info->src_port, p->dst, info->dst_port);
        if (p->from_client || is_flow(f, p->dst, info->dst_port, p->src, info->src_port))
            flow = f;
        /* A flood of unfinished connections must not push out real ones. */
        bool kept = f->state == FLOW_ESTABLISHED && !f->closing && now - f->last < FLOW_IDLE;
        bool worst_kept = worst->state == FLOW_ESTABLISHED && !worst->closing &&
                          now - worst->last < FLOW_IDLE;
        if (f->state == FLOW_NONE ? worst->state != FLOW_NONE
                                  : worst->state != FLOW_NONE && kept <= worst_kept &&
                                        (kept < worst_kept || f->last < worst->last))
            worst = f;
    }

    if ((flags & TCP_SYN) && !(flags & TCP_RST)) {
        bool answer = flags & TCP_ACK;
        /* A SYN in the middle of a connection is a repeat or a trick. After its
         * end, the same ports may be used again. */
        if (!flow || (!answer && (flow->closing || now - flow->last >= FLOW_IDLE))) {
            flow = flow ? flow : worst;
            *flow = (Flow){.state = FLOW_ASKED};
            memcpy(flow->client, answer ? p->dst : p->src, 16);
            memcpy(flow->server, answer ? p->src : p->dst, 16);
            flow->client_port = answer ? info->dst_port : info->src_port;
            flow->server_port = answer ? info->src_port : info->dst_port;
            p->from_client = !answer;
        }
        if (answer && !p->from_client && flow->state == FLOW_ASKED)
            flow->state = FLOW_ANSWERED;
    } else if (flow && p->from_client && flow->state == FLOW_ANSWERED && (flags & TCP_ACK) &&
               !(flags & TCP_RST)) {
        flow->state = FLOW_ESTABLISHED;
    }
    if (!flow)
        return;
    flow->closing |= (flags & (TCP_FIN | TCP_RST)) != 0;
    flow->last = now;
    p->flow = flow;
}

void rules_packet(RuleSet *set, const PacketInfo *info, const uint8_t *data, int64_t now,
                  RuleHit hit, void *user)
{
    Packet p = {.info = info};
    Protocol protocol = info->protocol == PROTO_ICMPV6 ? PROTO_ICMP : info->protocol;

    if (set->count == 0 || protocol == PROTO_ARP || protocol == PROTO_UNKNOWN ||
        !to_bytes(info->src, p.src) || !to_bytes(info->dst, p.dst))
        return;
    p.payload = data + info->payload_offset;
    p.length = info->payload_length < PAYLOAD_MAX ? (int)info->payload_length : PAYLOAD_MAX;
    if (set->uses_flow && protocol == PROTO_TCP && info->has_ports)
        follow_flow(set, &p, now);

    for (size_t i = 0; i < set->count; i++) {
        const Rule *rule = &set->rules[i];
        bool ports = rule->protocol == PROTO_TCP || rule->protocol == PROTO_UDP;
        if ((rule->protocol != PROTO_OTHER_IP && rule->protocol != protocol) ||
            (ports && !info->has_ports) || !flags_match(rule, info->tcp_flags) ||
            !(sides_match(rule, &p, false) || (rule->both_ways && sides_match(rule, &p, true))) ||
            !in_range(&rule->size, p.length) || !flow_match(rule, &p))
            continue;
        if ((rule->icmp_type.used || rule->icmp_code.used) &&
            !(info->has_icmp && in_range(&rule->icmp_type, info->icmp_type) &&
              in_range(&rule->icmp_code, info->icmp_code)))
            continue;
        if (contents_match(set, rule, &p) && rate_allows(set, (int)i, &p, now))
            hit(&rule->name, info, user);
    }
}
