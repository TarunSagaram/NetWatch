/* Detection rules that the user writes, in a part of Snort's rule language. Reads
 * the text, says what is wrong with it, and finds the packets that match.
 * No GTK and no libpcap. Memory is fixed once the rules are read. A rule that asks
 * for anything unsupported is refused, never followed only in part. */
#ifndef RULES_H
#define RULES_H

#include "decode.h"

#define RULES_MAX 500
#define RULE_MESSAGE_LEN 128
#define RULE_PROBLEM_LEN 200
#define RULE_FIRST_SID 1000001 /* Snort leaves the numbers from a million up to users */

typedef struct {
    uint32_t sid;
    char message[RULE_MESSAGE_LEN]; /* may be empty */
} RuleName;

typedef struct {
    int line; /* counts from 1 */
    char text[RULE_PROBLEM_LEN];
} RuleProblem;

typedef struct RuleSet RuleSet;

/* Rules with a problem are left out, and the others work. NULL if out of memory. */
RuleSet *rules_read(const char *text);
void rules_free(RuleSet *set);

size_t rules_count(const RuleSet *set);
size_t rules_problem_count(const RuleSet *set);
const RuleProblem *rules_problem(const RuleSet *set, size_t index);
uint32_t rules_next_sid(const RuleSet *set);

/* What the rules need to see, as a pcap filter. Empty if there are none. */
const char *rules_filter(const RuleSet *set);

/* Calls hit for each rule that the packet sets off. data is the whole packet that
 * info describes. now is in microseconds and must never run backwards. */
typedef void (*RuleHit)(const RuleName *rule, const PacketInfo *info, void *user);
void rules_packet(RuleSet *set, const PacketInfo *info, const uint8_t *data, int64_t now,
                  RuleHit hit, void *user);

#endif
