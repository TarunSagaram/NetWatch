/* A small, strict JSON reader for replies that come from the network. */
#ifndef JSON_H
#define JSON_H

#include <stddef.h>

typedef enum {
    JSON_NULL, JSON_FALSE, JSON_TRUE, JSON_NUMBER, JSON_STRING, JSON_ARRAY, JSON_OBJECT,
} JsonType;

typedef struct Json {
    JsonType type;
    double number;
    const char *string;       /* JSON_STRING only */
    const char *key;          /* set when the parent is an object */
    const struct Json *child; /* first item of an array or object */
    const struct Json *next;  /* the item after this one */
} Json;

typedef struct JsonDoc JsonDoc;

/* Returns NULL if the text is not one complete, valid JSON value. */
JsonDoc *json_parse(const char *text, size_t len);
void json_free(JsonDoc *doc);
const Json *json_root(const JsonDoc *doc);

/* These accept NULL and the wrong type, so lookups can be chained. */
const Json *json_get(const Json *object, const char *key);
const Json *json_items(const Json *array);
const char *json_text(const Json *value, const char *otherwise);

#endif
