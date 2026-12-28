#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static char *trim_left(char *s) {
    while (*s && isspace((unsigned char)*s)) ++s;
    return s;
}

static void trim_right(char *s) {
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1]))
        s[--n] = '\0';
}

static int valid_interface_name(const char *name) {
    size_t n = strlen(name);
    if (n == 0 || n > NF_CONFIG_INTERFACE_NAME_MAX)
        return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }
    return 1;
}

static nf_config_result add_interface(nf_config *config, const char *name) {
    if (!valid_interface_name(name))
        return NF_CONFIG_BAD_INTERFACE;

    for (size_t i = 0; i < config->trusted_interface_count; ++i)
        if (strcmp(config->trusted_interfaces[i], name) == 0)
            return NF_CONFIG_DUPLICATE_INTERFACE;

    if (config->trusted_interface_count >=
        NF_CONFIG_MAX_TRUSTED_INTERFACES)
        return NF_CONFIG_TOO_MANY_INTERFACES;

    {
        size_t n = strlen(name);
        char *destination =
            config->trusted_interfaces[config->trusted_interface_count];

        if (n > NF_CONFIG_INTERFACE_NAME_MAX)
            return NF_CONFIG_BAD_INTERFACE;
        memcpy(destination, name, n);
        destination[n] = '\0';
        ++config->trusted_interface_count;
    }
    return NF_CONFIG_OK;
}

void nf_config_defaults(nf_config *config) {
    if (!config) return;
    memset(config, 0, sizeof(*config));
    config->mode = NF_MODE_OBSERVE;
    config->reconcile_ms = NF_CONFIG_DEFAULT_RECONCILE_MS;
    config->block_wan = 1u;
}

int nf_config_wan_rewrite_enabled(const nf_config *config) {
    return config && (config->mode == NF_MODE_NO_INTERNET ||
           (config->mode == NF_MODE_ALLOW_INTERNET_EXCEPT && config->block_wan));
}

nf_config_result nf_config_parse(const char *text, size_t length,
                                 nf_config *config) {
    if (!text || !config)
        return NF_CONFIG_SYNTAX;
    if (length > NF_CONFIG_MAX_BYTES)
        return NF_CONFIG_TOO_LARGE;
    if (memchr(text, '\0', length) != NULL)
        return NF_CONFIG_SYNTAX;

    /* UTF-8 BOM is encoding metadata, not an INI token. */
    if (length >= 3u && (unsigned char)text[0] == 0xefu &&
        (unsigned char)text[1] == 0xbbu && (unsigned char)text[2] == 0xbfu) {
        text += 3u;
        length -= 3u;
    }

    char *buffer = malloc(length + 1u);
    if (!buffer)
        return NF_CONFIG_SYNTAX;
    memcpy(buffer, text, length);
    buffer[length] = '\0';

    nf_config candidate;
    nf_config_defaults(&candidate);
    int in_firewall = 0;
    int seen_firewall_section = 0;
    int seen_mode = 0;
    int seen_reconcile = 0, seen_debug = 0, seen_block_wan = 0, seen_update_dns = 0;

    char *cursor = buffer;
    while (*cursor) {
        char *line = cursor;
        char *newline = strchr(cursor, '\n');
        if (newline) {
            *newline = '\0';
            cursor = newline + 1;
        } else {
            cursor += strlen(cursor);
        }

        char *cr = strchr(line, '\r');
        if (cr) {
            if (cr[1] != '\0') {
                free(buffer);
                return NF_CONFIG_SYNTAX;
            }
            *cr = '\0';
        }
        char *comment = strpbrk(line, "#;");
        if (comment) *comment = '\0';

        line = trim_left(line);
        trim_right(line);
        if (*line == '\0')
            continue;

        if (*line == '[') {
            size_t n = strlen(line);
            if (n < 3 || line[n - 1] != ']') {
                free(buffer);
                return NF_CONFIG_SYNTAX;
            }
            line[n - 1] = '\0';
            const char *section = trim_left(line + 1);
            if (strcmp(section, "firewall") != 0) {
                free(buffer);
                return NF_CONFIG_UNKNOWN_SECTION;
            }
            if (seen_firewall_section) {
                free(buffer);
                return NF_CONFIG_DUPLICATE_SECTION;
            }
            seen_firewall_section = 1;
            in_firewall = 1;
            continue;
        }

        if (!in_firewall) {
            free(buffer);
            return NF_CONFIG_SYNTAX;
        }

        char *eq = strchr(line, '=');
        if (!eq) {
            free(buffer);
            return NF_CONFIG_SYNTAX;
        }
        *eq = '\0';
        char *key = trim_left(line);
        trim_right(key);
        char *value = trim_left(eq + 1);
        trim_right(value);

        nf_config_result result = NF_CONFIG_OK;
        if (strcmp(key, "mode") == 0) {
            if (seen_mode) {
                result = NF_CONFIG_DUPLICATE_KEY;
            } else if (strcmp(value, "observe") == 0)
                candidate.mode = NF_MODE_OBSERVE;
            else if (strcmp(value, "strict") == 0 ||
                     strcmp(value, "no_internet") == 0)
                candidate.mode = NF_MODE_NO_INTERNET;
            else if (strcmp(value, "block_internet_except") == 0)
                candidate.mode = NF_MODE_BLOCK_INTERNET_EXCEPT;
            else if (strcmp(value, "allow_internet_except") == 0)
                candidate.mode = NF_MODE_ALLOW_INTERNET_EXCEPT;
            else if (strcmp(value, "rules") == 0)
                candidate.mode = NF_MODE_RULES;
            else
                result = NF_CONFIG_BAD_MODE;
            if (result == NF_CONFIG_OK)
                seen_mode = 1;
        } else if (strcmp(key, "trusted_interface") == 0) {
            result = add_interface(&candidate, value);
        } else if (strcmp(key, "debug") == 0) {
            if(seen_debug)result=NF_CONFIG_DUPLICATE_KEY;
            else if(!strcmp(value,"0")||!strcmp(value,"1")){
                candidate.debug=(uint8_t)(value[0]=='1');seen_debug=1;
            }else result=NF_CONFIG_BAD_DEBUG;
        } else if (strcmp(key, "update_dns") == 0) {
            if (seen_update_dns) result = NF_CONFIG_DUPLICATE_KEY;
            else if (!strcmp(value, "system") || !strcmp(value, "nanodns")) {
                candidate.update_use_nanodns = !strcmp(value, "nanodns");
                seen_update_dns = 1;
            } else result = NF_CONFIG_BAD_UPDATE_DNS;
        } else if (strcmp(key, "block_wan") == 0) {
            if (seen_block_wan) result = NF_CONFIG_DUPLICATE_KEY;
            else if (!strcmp(value, "true") || !strcmp(value, "1")) {
                candidate.block_wan = 1u; seen_block_wan = 1;
            } else if (!strcmp(value, "false") || !strcmp(value, "0")) {
                candidate.block_wan = 0u; seen_block_wan = 1;
            } else result = NF_CONFIG_BAD_BLOCK_WAN;
        } else if (strcmp(key, "reconcile_ms") == 0) {
            if (seen_reconcile) {
                result = NF_CONFIG_DUPLICATE_KEY;
            } else if (*value == '\0' || *value == '+' || *value == '-') {
                result = NF_CONFIG_BAD_RECONCILE;
            } else {
                errno = 0;
                char *end = NULL;
                unsigned long parsed = strtoul(value, &end, 10);
                if (errno || !end || *end != '\0' ||
                    parsed < NF_CONFIG_MIN_RECONCILE_MS ||
                    parsed > NF_CONFIG_MAX_RECONCILE_MS)
                    result = NF_CONFIG_BAD_RECONCILE;
                else
                    candidate.reconcile_ms = (uint32_t)parsed;
            }
            if (result == NF_CONFIG_OK)
                seen_reconcile = 1;
        } else {
            result = NF_CONFIG_UNKNOWN_KEY;
        }

        if (result != NF_CONFIG_OK) {
            free(buffer);
            return result;
        }
    }

    free(buffer);

    *config = candidate;
    return NF_CONFIG_OK;
}

const char *nf_config_result_name(nf_config_result result) {
    switch (result) {
    case NF_CONFIG_OK: return "OK";
    case NF_CONFIG_TOO_LARGE: return "TOO_LARGE";
    case NF_CONFIG_SYNTAX: return "SYNTAX";
    case NF_CONFIG_UNKNOWN_SECTION: return "UNKNOWN_SECTION";
    case NF_CONFIG_UNKNOWN_KEY: return "UNKNOWN_KEY";
    case NF_CONFIG_DUPLICATE_SECTION: return "DUPLICATE_SECTION";
    case NF_CONFIG_DUPLICATE_KEY: return "DUPLICATE_KEY";
    case NF_CONFIG_BAD_MODE: return "BAD_MODE";
    case NF_CONFIG_BAD_INTERFACE: return "BAD_INTERFACE";
    case NF_CONFIG_DUPLICATE_INTERFACE: return "DUPLICATE_INTERFACE";
    case NF_CONFIG_TOO_MANY_INTERFACES: return "TOO_MANY_INTERFACES";
    case NF_CONFIG_BAD_RECONCILE: return "BAD_RECONCILE";
    case NF_CONFIG_STRICT_WITHOUT_LAN: return "STRICT_WITHOUT_LAN";
    case NF_CONFIG_BAD_DEBUG: return "BAD_DEBUG";
    case NF_CONFIG_BAD_BLOCK_WAN: return "BAD_BLOCK_WAN";
    case NF_CONFIG_BAD_UPDATE_DNS: return "BAD_UPDATE_DNS";
    default: return "UNKNOWN";
    }
}
