#include "json.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Nested deeper than any real reply, and shallow enough for the stack. */
#define MAX_DEPTH 64
#define NODES_PER_BLOCK 512

typedef struct Block {
    struct Block *next;
    int used;
    Json nodes[NODES_PER_BLOCK];
} Block;

struct JsonDoc {
    Block *blocks;
    char *strings; /* decoded text is never longer than its JSON source */
    const Json *root;
};

typedef struct {
    JsonDoc *doc;
    const char *at, *end;
    char *out; /* where the next string goes */
} Reader;

static Json *node_new(Reader *r)
{
    Block *block = r->doc->blocks;
    if (!block || block->used == NODES_PER_BLOCK) {
        block = malloc(sizeof *block);
        if (!block)
            return NULL;
        block->next = r->doc->blocks;
        block->used = 0;
        r->doc->blocks = block;
    }
    Json *node = &block->nodes[block->used++];
    memset(node, 0, sizeof *node);
    return node;
}

static void skip_space(Reader *r)
{
    while (r->at < r->end && (*r->at == ' ' || *r->at == '\t' || *r->at == '\n' ||
                              *r->at == '\r'))
        r->at++;
}

static bool take(Reader *r, char c)
{
    if (r->at == r->end || *r->at != c)
        return false;
    r->at++;
    return true;
}

static bool take_word(Reader *r, const char *word)
{
    size_t len = strlen(word);
    if ((size_t)(r->end - r->at) < len || memcmp(r->at, word, len) != 0)
        return false;
    r->at += len;
    return true;
}

static bool read_hex4(Reader *r, uint32_t *code)
{
    if (r->end - r->at < 4)
        return false;
    *code = 0;
    for (int i = 0; i < 4; i++) {
        char c = *r->at++;
        int digit = c >= '0' && c <= '9' ? c - '0'
                  : c >= 'a' && c <= 'f' ? c - 'a' + 10
                  : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (digit < 0)
            return false;
        *code = *code * 16 + (uint32_t)digit;
    }
    return true;
}

static void put_utf8(Reader *r, uint32_t c)
{
    if (c < 0x80) {
        *r->out++ = (char)c;
    } else if (c < 0x800) {
        *r->out++ = (char)(0xc0 | c >> 6);
        *r->out++ = (char)(0x80 | (c & 0x3f));
    } else if (c < 0x10000) {
        *r->out++ = (char)(0xe0 | c >> 12);
        *r->out++ = (char)(0x80 | (c >> 6 & 0x3f));
        *r->out++ = (char)(0x80 | (c & 0x3f));
    } else {
        *r->out++ = (char)(0xf0 | c >> 18);
        *r->out++ = (char)(0x80 | (c >> 12 & 0x3f));
        *r->out++ = (char)(0x80 | (c >> 6 & 0x3f));
        *r->out++ = (char)(0x80 | (c & 0x3f));
    }
}

/* Reads the four digits after \u, and the second half of a surrogate pair. */
static bool read_unicode(Reader *r)
{
    uint32_t code, low;
    if (!read_hex4(r, &code))
        return false;
    if (code >= 0xd800 && code < 0xdc00) {
        if (!take(r, '\\') || !take(r, 'u') || !read_hex4(r, &low) ||
            low < 0xdc00 || low > 0xdfff)
            return false;
        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
    } else if (code >= 0xdc00 && code < 0xe000) {
        return false;
    }
    put_utf8(r, code ? code : ' '); /* a zero would end the C string early */
    return true;
}

static const char *read_string(Reader *r)
{
    if (!take(r, '"'))
        return NULL;
    char *start = r->out;
    while (r->at < r->end) {
        char c = *r->at++;
        if (c == '"') {
            *r->out++ = '\0';
            return start;
        }
        if ((unsigned char)c < 0x20)
            return NULL;
        if (c != '\\') {
            *r->out++ = c;
            continue;
        }
        if (r->at == r->end)
            return NULL;
        switch (c = *r->at++) {
        case '"': case '\\': case '/': *r->out++ = c; break;
        case 'b': *r->out++ = '\b'; break;
        case 'f': *r->out++ = '\f'; break;
        case 'n': *r->out++ = '\n'; break;
        case 'r': *r->out++ = '\r'; break;
        case 't': *r->out++ = '\t'; break;
        case 'u':
            if (!read_unicode(r))
                return NULL;
            break;
        default: return NULL;
        }
    }
    return NULL;
}

static bool is_digit(const Reader *r)
{
    return r->at < r->end && *r->at >= '0' && *r->at <= '9';
}

static bool read_number(Reader *r, double *out)
{
    char text[64];
    const char *start = r->at;

    take(r, '-');
    if (!is_digit(r))
        return false;
    if (!take(r, '0'))
        while (is_digit(r))
            r->at++;
    if (take(r, '.')) {
        if (!is_digit(r))
            return false;
        while (is_digit(r))
            r->at++;
    }
    if (take(r, 'e') || take(r, 'E')) {
        if (!take(r, '+'))
            take(r, '-');
        if (!is_digit(r))
            return false;
        while (is_digit(r))
            r->at++;
    }
    size_t len = (size_t)(r->at - start);
    if (len >= sizeof text)
        return false;
    memcpy(text, start, len);
    text[len] = '\0';
    /* GTK sets the user's locale, where strtod() may expect a decimal comma. */
    double value = 0, scale = 1;
    const char *p = text + (text[0] == '-');
    for (; *p >= '0' && *p <= '9'; p++)
        value = value * 10 + (*p - '0');
    if (*p == '.')
        for (p++; *p >= '0' && *p <= '9'; p++)
            value += (*p - '0') * (scale /= 10);
    if (*p == 'e' || *p == 'E') {
        int exponent = atoi(p + 1 + (p[1] == '+'));
        for (int i = 0; i < abs(exponent) && i < 400; i++)
            value = exponent > 0 ? value * 10 : value / 10;
    }
    *out = text[0] == '-' ? -value : value;
    return true;
}

static Json *read_value(Reader *r, int depth);

static bool read_items(Reader *r, Json *parent, char close, int depth)
{
    const Json **link = &parent->child;

    skip_space(r);
    if (take(r, close))
        return true;
    do {
        const char *key = NULL;
        if (parent->type == JSON_OBJECT) {
            skip_space(r);
            key = read_string(r);
            skip_space(r);
            if (!key || !take(r, ':'))
                return false;
        }
        Json *item = read_value(r, depth);
        if (!item)
            return false;
        item->key = key;
        *link = item;
        link = &item->next;
        skip_space(r);
    } while (take(r, ','));
    return take(r, close);
}

static Json *read_value(Reader *r, int depth)
{
    Json *node = node_new(r);
    skip_space(r);
    if (!node || depth >= MAX_DEPTH || r->at == r->end)
        return NULL;

    bool ok;
    switch (*r->at) {
    case '{':
        r->at++;
        node->type = JSON_OBJECT;
        ok = read_items(r, node, '}', depth + 1);
        break;
    case '[':
        r->at++;
        node->type = JSON_ARRAY;
        ok = read_items(r, node, ']', depth + 1);
        break;
    case '"':
        node->type = JSON_STRING;
        ok = (node->string = read_string(r)) != NULL;
        break;
    case 't': node->type = JSON_TRUE; ok = take_word(r, "true"); break;
    case 'f': node->type = JSON_FALSE; ok = take_word(r, "false"); break;
    case 'n': node->type = JSON_NULL; ok = take_word(r, "null"); break;
    default:
        node->type = JSON_NUMBER;
        ok = read_number(r, &node->number);
    }
    return ok ? node : NULL;
}

JsonDoc *json_parse(const char *text, size_t len)
{
    JsonDoc *doc = calloc(1, sizeof *doc);
    if (!doc)
        return NULL;
    doc->strings = malloc(len + 1);
    if (doc->strings) {
        Reader r = { .doc = doc, .at = text, .end = text + len, .out = doc->strings };
        doc->root = read_value(&r, 0);
        skip_space(&r);
        if (doc->root && r.at == r.end)
            return doc;
    }
    json_free(doc);
    return NULL;
}

void json_free(JsonDoc *doc)
{
    if (!doc)
        return;
    while (doc->blocks) {
        Block *next = doc->blocks->next;
        free(doc->blocks);
        doc->blocks = next;
    }
    free(doc->strings);
    free(doc);
}

const Json *json_root(const JsonDoc *doc)
{
    return doc->root;
}

const Json *json_get(const Json *object, const char *key)
{
    if (!object || object->type != JSON_OBJECT)
        return NULL;
    for (const Json *item = object->child; item; item = item->next)
        if (strcmp(item->key, key) == 0)
            return item;
    return NULL;
}

const Json *json_items(const Json *array)
{
    return array && array->type == JSON_ARRAY ? array->child : NULL;
}

const char *json_text(const Json *value, const char *otherwise)
{
    return value && value->type == JSON_STRING ? value->string : otherwise;
}
