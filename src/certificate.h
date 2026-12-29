/* Reads the parts of an X.509 certificate that show whether it is sound.
 * Pure functions: no GTK, no global state. Checking who signed it is done elsewhere. */
#ifndef CERTIFICATE_H
#define CERTIFICATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char subject[128]; /* who it was issued to */
    char issuer[128];  /* who issued it */
    int64_t not_before, not_after; /* Unix time */
    char names[256];   /* the first sites it covers, separated by ", " */
    unsigned n_names;  /* all of them */
    char key[32];      /* such as "RSA 2048" */
    bool weak_key;
    char signature[32]; /* such as "SHA-256 with RSA" */
    bool weak_signature;
    bool self_issued; /* issuer and subject are the same */
} Certificate;

/* Reads DER, the form that servers send. Returns false if it is damaged. */
bool certificate_read(const uint8_t *der, size_t length, Certificate *out);

#endif
