/* Tests for the JSON reader and the NVD reply parser. No network. */
#include "../src/flaws.h"
#include "../src/json.h"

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

static void test_json_values(void)
{
    static const char TEXT[] = " {\"a\": [1, -2.5, 1e2], \"b\": \"x\\u00e9\\ud83d\\ude00\\n\", "
                               "\"c\": null, \"d\": {\"e\": true}} ";
    JsonDoc *doc = json_parse(TEXT, strlen(TEXT));
    CHECK(doc != NULL);
    if (!doc)
        return;
    const Json *a = json_items(json_get(json_root(doc), "a"));
    CHECK(a && a->number == 1);
    CHECK(a && a->next && a->next->number == -2.5);
    CHECK(a && a->next && a->next->next && a->next->next->number == 100);
    CHECK(strcmp(json_text(json_get(json_root(doc), "b"), ""),
                 "x\xc3\xa9\xf0\x9f\x98\x80\n") == 0);
    CHECK(json_get(json_get(json_root(doc), "d"), "e")->type == JSON_TRUE);
    CHECK(json_get(json_get(json_root(doc), "missing"), "e") == NULL);
    json_free(doc);
}

static void test_json_rejects(void)
{
    static const char *const BAD[] = {
        "", "{", "[1,]", "{\"a\"}", "{\"a\":1,}", "[1] 2", "tru", "\"a", "\"\\x\"", "\"\\u12\"",
        "\"\\ud800\"", "01", "1.", "-", "{a:1}", "\"a\nb\"",
    };
    for (size_t i = 0; i < sizeof BAD / sizeof *BAD; i++) {
        JsonDoc *doc = json_parse(BAD[i], strlen(BAD[i]));
        if (doc)
            printf("  accepted: %s\n", BAD[i]);
        CHECK(doc == NULL);
        json_free(doc);
    }
    char deep[100000];
    memset(deep, '[', sizeof deep);
    CHECK(json_parse(deep, sizeof deep) == NULL);
}

/* Shortened from real replies. */
#define SCORE(system, type, score) "\"" system "\":[{\"type\":\"" type                      \
    "\",\"cvssData\":{\"baseScore\":" score "}}]"
#define CVE(id, extra, metrics, operator, criteria) "{\"cve\":{\"id\":\"" id "\"," extra    \
    "\"descriptions\":[{\"lang\":\"es\",\"value\":\"no\"},{\"lang\":\"en\",\"value\":"      \
    "\"About " id "\"}],\"metrics\":{" metrics "},\"configurations\":[{" operator            \
    "\"nodes\":[{\"operator\":\"OR\",\"cpeMatch\":[{\"vulnerable\":true,\"criteria\":"      \
    "\"cpe:2.3:a:" criteria ":*:*:*:*:*:*:*:*\"}]}]}]}}"
#define AND "\"operator\":\"AND\","

static const char REPLY[] = "{\"totalResults\":5,\"vulnerabilities\":["
    CVE("CVE-2008-3844", "", SCORE("cvssMetricV2", "Primary", "9.3"), AND, "openbsd:openssh") ","
    CVE("CVE-2025-32728", "", SCORE("cvssMetricV31", "Secondary", "4.3"), "",
        "openbsd:openssh") ","
    CVE("CVE-2024-6387", "", SCORE("cvssMetricV31", "Primary", "8.1") ","
        "\"ssvcV203\":[{\"source\":\"x\"}]", "", "openbsd:openssh") ","
    CVE("CVE-2026-1", "\"cisaExploitAdd\":\"2026-01-01\",",
        SCORE("cvssMetricV31", "Primary", "5.0"), "", "openbsd:openssh") ","
    CVE("CVE-2026-2", "", "", "", "openbsd:openssh")
    "]}";

static void test_reply(void)
{
    FlawList list = { 0 };
    CHECK(flaws_add_reply(&list, REPLY, strlen(REPLY), "openbsd:openssh", "OpenSSH 9.6p1"));
    CHECK(flaws_add_reply(&list, REPLY, strlen(REPLY), "openbsd:openssh", "again"));
    CHECK(list.count == 5); /* the second reply only had duplicates */
    if (list.count == 5) {
        flaws_sort(&list);
        CHECK(strcmp(list.items[0].id, "CVE-2026-1") == 0 && list.items[0].exploited);
        CHECK(strcmp(list.items[1].id, "CVE-2024-6387") == 0);
        CHECK(list.items[1].score == 8.1 && list.items[1].severity == SEVERITY_HIGH);
        CHECK(strcmp(list.items[1].summary, "About CVE-2024-6387") == 0);
        CHECK(strcmp(list.items[1].software, "OpenSSH 9.6p1") == 0);
        CHECK(list.items[2].severity == SEVERITY_MEDIUM);
        CHECK(list.items[3].severity == SEVERITY_NONE);
        CHECK(strcmp(list.items[4].id, "CVE-2008-3844") == 0 && list.items[4].conditional);
    }
    CHECK(flaws_worst(&list) == SEVERITY_HIGH);
    CHECK(flaws_unconditional(&list) == 4);
    flaws_clear(&list);
}

static void test_bad_replies(void)
{
    static const char *const BAD[] = { "", "<html>busy</html>", "{}", "[]",
                                       "{\"vulnerabilities\":1}" };
    FlawList list = { 0 };
    for (size_t i = 0; i < sizeof BAD / sizeof *BAD; i++)
        CHECK(!flaws_add_reply(&list, BAD[i], strlen(BAD[i]), "a:b", ""));
    CHECK(list.count == 0);

    static const char ODD[] = "{\"vulnerabilities\":[1,{\"cve\":{\"id\":\"CVE-1/../x\"}},"
                              "{\"cve\":{\"id\":\"CVE-2020-1\",\"metrics\":[]}}]}";
    CHECK(flaws_add_reply(&list, ODD, strlen(ODD), "a:b", ""));
    CHECK(list.count == 1);
    flaws_clear(&list);
}

static void test_damaged(void)
{
    srand(1);
    size_t len = strlen(REPLY);
    for (int round = 0; round < 20000; round++) {
        size_t cut = round % 2 ? len : (size_t)rand() % len;
        char *copy = malloc(cut ? cut : 1);
        memcpy(copy, REPLY, cut);
        for (int i = rand() % 4; cut && i > 0; i--)
            copy[(size_t)rand() % cut] = (char)rand();
        FlawList list = { 0 };
        flaws_add_reply(&list, copy, cut, "openbsd:openssh", "x");
        flaws_sort(&list);
        flaws_clear(&list);
        free(copy);
    }
}

int main(void)
{
    struct { const char *name; void (*run)(void); } tests[] = {
        { "JSON values", test_json_values },
        { "broken JSON is rejected", test_json_rejects },
        { "a database reply", test_reply },
        { "unusable replies", test_bad_replies },
        { "20,000 damaged replies", test_damaged },
    };
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        int before = failures;
        printf("%s\n", tests[i].name);
        tests[i].run();
        printf("  %s\n", failures == before ? "ok" : "FAILED");
    }
    return failures != 0;
}
