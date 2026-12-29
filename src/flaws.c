#include "flaws.h"

#include "json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Newer scoring systems have a "critical" step that the oldest one lacks. */
static Severity severity_of(double score, bool has_critical)
{
    if (score >= 9 && has_critical)
        return SEVERITY_CRITICAL;
    if (score >= 7)
        return SEVERITY_HIGH;
    if (score >= 4)
        return SEVERITY_MEDIUM;
    return score > 0 ? SEVERITY_LOW : SEVERITY_NONE;
}

/* A flaw can carry several scores. The NVD's own ("Primary") wins, then the
 * newest scoring system. */
static void read_score(const Json *metrics, Flaw *flaw)
{
    static const char *const SYSTEMS[] = { "cvssMetricV31", "cvssMetricV40", "cvssMetricV30",
                                           "cvssMetricV2" };
    for (int primary = 1; primary >= 0; primary--) {
        for (int i = 0; i < 4; i++) {
            const Json *metric = json_items(json_get(metrics, SYSTEMS[i]));
            /* The oldest system only counts when nothing newer exists. */
            if (primary && i == 3)
                continue;
            for (; metric; metric = metric->next) {
                const char *type = json_text(json_get(metric, "type"), "");
                const Json *score = json_get(json_get(metric, "cvssData"), "baseScore");
                if ((primary && strcmp(type, "Primary") != 0) || !score ||
                    score->type != JSON_NUMBER)
                    continue;
                flaw->score = score->number;
                flaw->severity = severity_of(score->number, i != 3);
                return;
            }
        }
    }
}

/* Whether one group of conditions names the product as the vulnerable part. */
static bool names_product(const Json *configuration, const char *prefix)
{
    const Json *node = json_items(json_get(configuration, "nodes"));
    for (; node; node = node->next) {
        const Json *match = json_items(json_get(node, "cpeMatch"));
        for (; match; match = match->next) {
            const Json *vulnerable = json_get(match, "vulnerable");
            if (vulnerable && vulnerable->type == JSON_TRUE &&
                strncmp(json_text(json_get(match, "criteria"), ""), prefix,
                        strlen(prefix)) == 0)
                return true;
        }
    }
    return false;
}

/* True when every group that names the product also requires something else,
 * such as a certain operating system, that a scan cannot confirm. */
static bool is_conditional(const Json *cve, const char *product)
{
    char prefix[128];
    bool conditional = false;
    snprintf(prefix, sizeof prefix, "cpe:2.3:a:%s:", product);
    const Json *group = json_items(json_get(cve, "configurations"));
    for (; group; group = group->next) {
        if (!names_product(group, prefix))
            continue;
        if (strcmp(json_text(json_get(group, "operator"), "OR"), "AND") != 0)
            return false;
        conditional = true;
    }
    return conditional;
}

static const char *english_summary(const Json *cve)
{
    const Json *text = json_items(json_get(cve, "descriptions"));
    for (; text; text = text->next)
        if (strcmp(json_text(json_get(text, "lang"), ""), "en") == 0)
            return json_text(json_get(text, "value"), "");
    return "";
}

/* Only accepts "CVE-" and digits, because the id becomes part of a link. */
static bool valid_id(const char *id)
{
    return strncmp(id, "CVE-", 4) == 0 && strlen(id) < sizeof ((Flaw *)0)->id &&
           strspn(id + 4, "0123456789-") == strlen(id + 4);
}

static bool contains(const FlawList *list, const char *id)
{
    for (size_t i = 0; i < list->count; i++)
        if (strcmp(list->items[i].id, id) == 0)
            return true;
    return false;
}

bool flaws_add_reply(FlawList *list, const char *json, size_t len, const char *product,
                     const char *software)
{
    JsonDoc *doc = json_parse(json, len);
    if (!doc)
        return false;
    const Json *found = json_get(json_root(doc), "vulnerabilities");
    size_t extra = 0;
    for (const Json *item = json_items(found); item; item = item->next)
        extra++;
    Flaw *grown = realloc(list->items, (list->count + extra + 1) * sizeof *grown);
    if (!found || found->type != JSON_ARRAY || !grown) {
        if (grown)
            list->items = grown;
        json_free(doc);
        return false;
    }
    list->items = grown;

    for (const Json *item = json_items(found); item; item = item->next) {
        const Json *cve = json_get(item, "cve");
        const char *id = json_text(json_get(cve, "id"), "");
        if (!valid_id(id) || contains(list, id))
            continue;
        Flaw flaw = { .exploited = json_get(cve, "cisaExploitAdd") != NULL,
                      .conditional = is_conditional(cve, product),
                      .summary = strdup(english_summary(cve)) };
        snprintf(flaw.id, sizeof flaw.id, "%s", id);
        snprintf(flaw.software, sizeof flaw.software, "%s", software);
        read_score(json_get(cve, "metrics"), &flaw);
        list->items[list->count++] = flaw;
    }
    json_free(doc);
    return true;
}

static int compare(const void *a, const void *b)
{
    const Flaw *x = a, *y = b;
    if (x->conditional != y->conditional)
        return x->conditional - y->conditional;
    if (x->exploited != y->exploited)
        return y->exploited - x->exploited;
    if (x->score != y->score)
        return x->score < y->score ? 1 : -1;
    return strcmp(y->id, x->id);
}

void flaws_sort(FlawList *list)
{
    if (list->count > 0)
        qsort(list->items, list->count, sizeof *list->items, compare);
}

void flaws_clear(FlawList *list)
{
    for (size_t i = 0; i < list->count; i++)
        free(list->items[i].summary);
    free(list->items);
    *list = (FlawList){ 0 };
}

Severity flaws_worst(const FlawList *list)
{
    Severity worst = SEVERITY_NONE;
    for (size_t i = 0; i < list->count; i++)
        if (!list->items[i].conditional && list->items[i].severity > worst)
            worst = list->items[i].severity;
    return worst;
}

size_t flaws_unconditional(const FlawList *list)
{
    size_t n = 0;
    for (size_t i = 0; i < list->count; i++)
        n += !list->items[i].conditional;
    return n;
}

const char *severity_name(Severity severity)
{
    static const char *const NAMES[] = { "Not scored", "Low", "Medium", "High", "Critical" };
    return NAMES[severity];
}
