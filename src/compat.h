/* Text functions that Linux has and Windows lacks. */
#ifndef COMPAT_H
#define COMPAT_H

#include <string.h>

#ifdef _WIN32
static inline char *strcasestr(const char *text, const char *part)
{
    size_t len = strlen(part);
    for (; *text; text++)
        if (_strnicmp(text, part, len) == 0)
            return (char *)text;
    return len == 0 ? (char *)text : NULL;
}
#endif

#endif
