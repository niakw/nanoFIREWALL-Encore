#include "domain_list.h"

#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void nf_domain_list_init(nf_domain_list *list) {
    if (list)
        memset(list, 0, sizeof(*list));
}

void nf_domain_list_free(nf_domain_list *list) {
    if (!list)
        return;
    for (size_t i = 0; i < list->count; ++i) {
        if (list->items[i]) {
            memset(list->items[i], 0, strlen(list->items[i]));
            free(list->items[i]);
        }
    }
    free(list->items);
    memset(list, 0, sizeof(*list));
}

static nf_domain_result normalize_pattern(const char *pattern,
                                          char out[NF_DOMAIN_PATTERN_MAX + 1u]) {
    if (!pattern || !out)
        return NF_DOMAIN_BAD_INPUT;

    size_t length = strlen(pattern);
    if (length == 0 || length > NF_DOMAIN_PATTERN_MAX)
        return NF_DOMAIN_BAD_PATTERN;

    int has_alnum = 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char ch = (unsigned char)pattern[i];
        if (isalnum(ch)) {
            out[i] = (char)tolower(ch);
            has_alnum = 1;
        } else if (ch == '.' || ch == '-' || ch == '_' || ch == '*') {
            out[i] = (char)ch;
        } else {
            return NF_DOMAIN_BAD_PATTERN;
        }
    }
    out[length] = '\0';

    if (!has_alnum || out[0] == '.' || out[length - 1u] == '.')
        return NF_DOMAIN_BAD_PATTERN;
    if (strcmp(out, "*") == 0)
        return NF_DOMAIN_BAD_PATTERN;

    return NF_DOMAIN_OK;
}

nf_domain_result nf_domain_list_add(nf_domain_list *list,
                                    const char *pattern) {
    if (!list || !pattern)
        return NF_DOMAIN_BAD_INPUT;

    char normalized[NF_DOMAIN_PATTERN_MAX + 1u];
    nf_domain_result result = normalize_pattern(pattern, normalized);
    if (result != NF_DOMAIN_OK)
        return result;

    for (size_t i = 0; i < list->count; ++i)
        if (strcmp(list->items[i], normalized) == 0)
            return NF_DOMAIN_DUPLICATE;

    if (list->count >= NF_DOMAIN_MAX_ENTRIES)
        return NF_DOMAIN_TOO_MANY;

    if (list->count == list->capacity) {
        size_t next = list->capacity ? list->capacity * 2u : 32u;
        if (next > NF_DOMAIN_MAX_ENTRIES)
            next = NF_DOMAIN_MAX_ENTRIES;
        if (next < list->count + 1u ||
            next > SIZE_MAX / sizeof(*list->items))
            return NF_DOMAIN_OOM;
        void *memory = realloc(list->items, next * sizeof(*list->items));
        if (!memory)
            return NF_DOMAIN_OOM;
        list->items = memory;
        list->capacity = next;
    }

    size_t bytes = strlen(normalized) + 1u;
    char *copy = malloc(bytes);
    if (!copy)
        return NF_DOMAIN_OOM;
    memcpy(copy, normalized, bytes);
    list->items[list->count++] = copy;
    return NF_DOMAIN_OK;
}

const char *nf_domain_result_name(nf_domain_result result) {
    switch (result) {
    case NF_DOMAIN_OK: return "OK";
    case NF_DOMAIN_BAD_INPUT: return "BAD_INPUT";
    case NF_DOMAIN_BAD_PATTERN: return "BAD_PATTERN";
    case NF_DOMAIN_DUPLICATE: return "DUPLICATE";
    case NF_DOMAIN_TOO_MANY: return "TOO_MANY";
    case NF_DOMAIN_OOM: return "OOM";
    default: return "UNKNOWN";
    }
}
