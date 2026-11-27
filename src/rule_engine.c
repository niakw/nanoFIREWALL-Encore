#include "rule_engine.h"

#include <sys/socket.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int valid_action(nf_action action) {
    return action == NF_ACTION_ALLOW || action == NF_ACTION_DENY;
}

static size_t family_bytes(nf_rule_family family) {
    if (family == NF_RULE_AF_IPV4)
        return 4u;
    if (family == NF_RULE_AF_IPV6)
        return 16u;
    return 0u;
}

void nf_rule_set_init(nf_rule_set *set,
                      nf_action default_in,
                      nf_action default_out) {
    if (!set)
        return;
    memset(set, 0, sizeof(*set));
    set->default_in = valid_action(default_in) ? default_in : NF_ACTION_DENY;
    set->default_out = valid_action(default_out) ? default_out : NF_ACTION_DENY;
}

void nf_rule_set_free(nf_rule_set *set) {
    if (!set)
        return;
    free(set->rules);
    memset(set, 0, sizeof(*set));
}

nf_rule_result nf_rule_set_add(nf_rule_set *set,
                               const nf_filter_rule *rule) {
    if (!set || !rule)
        return NF_RULE_BAD_INPUT;
    if (!valid_action(rule->action))
        return NF_RULE_BAD_ACTION;
    if (set->rule_count >= NF_RULE_MAX_ENTRIES)
        return NF_RULE_TOO_MANY;
    if (rule->direction != NF_DIR_IN && rule->direction != NF_DIR_OUT)
        return NF_RULE_BAD_DIRECTION;
    if (rule->family != NF_RULE_AF_ANY &&
        rule->family != NF_RULE_AF_IPV4 &&
        rule->family != NF_RULE_AF_IPV6)
        return NF_RULE_BAD_FAMILY;
    if (rule->protocol != NF_PROTO_ANY &&
        rule->protocol != NF_PROTO_TCP &&
        rule->protocol != NF_PROTO_UDP &&
        rule->protocol != NF_PROTO_ICMP &&
        rule->protocol != NF_PROTO_ICMPV6)
        return NF_RULE_BAD_PROTOCOL;

    if (set->rule_count == set->rule_capacity) {
        size_t next = set->rule_capacity ? set->rule_capacity * 2u : 16u;
        if (next < set->rule_capacity ||
            next > SIZE_MAX / sizeof(*set->rules))
            return NF_RULE_OOM;

        void *memory = realloc(set->rules, next * sizeof(*set->rules));
        if (!memory)
            return NF_RULE_OOM;
        set->rules = memory;
        set->rule_capacity = next;
    }

    set->rules[set->rule_count++] = *rule;
    return NF_RULE_OK;
}

static int cidr_match(const nf_cidr *cidr,
                      nf_rule_family family,
                      const uint8_t address[16]) {
    if (cidr->any)
        return 1;
    if (cidr->family != family)
        return 0;

    size_t bytes = family_bytes(family);
    unsigned bits = cidr->prefix_length;
    for (size_t i = 0; i < bytes; ++i) {
        unsigned used = bits >= 8u ? 8u : bits;
        uint8_t mask = used ?
            (uint8_t)(0xffu << (8u - used)) : 0;
        if ((address[i] & mask) != (cidr->address[i] & mask))
            return 0;
        bits = bits > used ? bits - used : 0u;
    }
    return 1;
}

static int port_match(const nf_port_range *range, uint16_t port) {
    return range->any ||
           (port >= range->first && port <= range->last);
}

static int rule_match(const nf_filter_rule *rule,
                      const nf_flow *flow) {
    if (rule->direction != flow->direction)
        return 0;
    if (rule->family != NF_RULE_AF_ANY &&
        rule->family != flow->family)
        return 0;
    if (rule->protocol != NF_PROTO_ANY &&
        rule->protocol != flow->protocol)
        return 0;
    if (!rule->any_interface &&
        rule->interface_id != flow->interface_id)
        return 0;
    if (!cidr_match(&rule->source, flow->family, flow->source) ||
        !cidr_match(&rule->destination,
                    flow->family,
                    flow->destination))
        return 0;

    if ((flow->protocol == NF_PROTO_TCP ||
         flow->protocol == NF_PROTO_UDP) &&
        (!port_match(&rule->source_ports, flow->source_port) ||
         !port_match(&rule->destination_ports,
                     flow->destination_port)))
        return 0;

    return 1;
}

nf_action nf_rule_evaluate(const nf_rule_set *set,
                           const nf_flow *flow,
                           size_t *matched_index) {
    if (matched_index)
        *matched_index = SIZE_MAX;
    if (!set || !flow)
        return NF_ACTION_DENY;

    for (size_t i = 0; i < set->rule_count; ++i) {
        if (!rule_match(&set->rules[i], flow))
            continue;
        if (matched_index)
            *matched_index = i;
        return set->rules[i].action;
    }

    return flow->direction == NF_DIR_IN ?
           set->default_in : set->default_out;
}

nf_rule_result nf_parse_cidr(const char *text, nf_cidr *cidr) {
    if (!text || !cidr)
        return NF_RULE_BAD_INPUT;

    memset(cidr, 0, sizeof(*cidr));
    if (strcmp(text, "*") == 0) {
        cidr->any = 1;
        cidr->family = NF_RULE_AF_ANY;
        return NF_RULE_OK;
    }

    char buffer[80];
    size_t length = strlen(text);
    if (length == 0 || length >= sizeof(buffer))
        return NF_RULE_BAD_CIDR;

    memcpy(buffer, text, length + 1u);
    char *slash = strchr(buffer, '/');
    if (!slash)
        return NF_RULE_BAD_CIDR;
    *slash++ = '\0';

    errno = 0;
    char *end = NULL;
    unsigned long prefix = strtoul(slash, &end, 10);
    if (errno || !end || *end != '\0')
        return NF_RULE_BAD_CIDR;

    if (inet_pton(AF_INET, buffer, cidr->address) == 1) {
        if (prefix > 32u)
            return NF_RULE_BAD_CIDR;
        cidr->family = NF_RULE_AF_IPV4;
        cidr->prefix_length = (uint8_t)prefix;
    } else if (inet_pton(AF_INET6, buffer, cidr->address) == 1) {
        if (prefix > 128u)
            return NF_RULE_BAD_CIDR;
        cidr->family = NF_RULE_AF_IPV6;
        cidr->prefix_length = (uint8_t)prefix;
    } else {
        return NF_RULE_BAD_CIDR;
    }

    size_t bytes = family_bytes(cidr->family);
    unsigned bits = cidr->prefix_length;
    for (size_t i = 0; i < bytes; ++i) {
        unsigned used = bits >= 8u ? 8u : bits;
        uint8_t mask = used ?
            (uint8_t)(0xffu << (8u - used)) : 0;
        if ((cidr->address[i] & (uint8_t)~mask) != 0)
            return NF_RULE_BAD_CIDR;
        bits = bits > used ? bits - used : 0u;
    }

    return NF_RULE_OK;
}

nf_rule_result nf_parse_port_range(const char *text,
                                   nf_port_range *range) {
    if (!text || !range)
        return NF_RULE_BAD_INPUT;

    memset(range, 0, sizeof(*range));
    if (strcmp(text, "*") == 0) {
        range->any = 1;
        return NF_RULE_OK;
    }

    char buffer[32];
    size_t length = strlen(text);
    if (!length || length >= sizeof(buffer))
        return NF_RULE_BAD_PORT;
    memcpy(buffer, text, length + 1u);

    char *dash = strchr(buffer, '-');
    char *end = NULL;
    errno = 0;
    unsigned long first = strtoul(buffer, &end, 10);
    if (errno || first > 65535u)
        return NF_RULE_BAD_PORT;

    unsigned long last = first;
    if (dash) {
        if (end != dash)
            return NF_RULE_BAD_PORT;
        errno = 0;
        last = strtoul(dash + 1, &end, 10);
        if (errno || last > 65535u || last < first)
            return NF_RULE_BAD_PORT;
    }

    if (!end || *end != '\0')
        return NF_RULE_BAD_PORT;

    range->first = (uint16_t)first;
    range->last = (uint16_t)last;
    return NF_RULE_OK;
}

static char *trim(char *text) {
    while (*text && isspace((unsigned char)*text))
        ++text;
    char *end = text + strlen(text);
    while (end > text &&
           isspace((unsigned char)end[-1]))
        *--end = '\0';
    return text;
}

nf_rule_result nf_parse_rule_line(const char *text,
                                  nf_filter_rule *rule) {
    if (!text || !rule)
        return NF_RULE_BAD_INPUT;

    char buffer[512];
    size_t length = strlen(text);
    if (!length || length >= sizeof(buffer))
        return NF_RULE_BAD_INPUT;
    memcpy(buffer, text, length + 1u);

    char *parts[9];
    size_t count = 0;
    char *cursor = buffer;
    while (count < 9) {
        parts[count++] = trim(cursor);
        char *comma = strchr(cursor, ',');
        if (!comma)
            break;
        *comma = '\0';
        cursor = comma + 1;
    }

    if (count != 9 || strchr(parts[8], ','))
        return NF_RULE_BAD_INPUT;

    memset(rule, 0, sizeof(*rule));

    if (strcmp(parts[0], "allow") == 0)
        rule->action = NF_ACTION_ALLOW;
    else if (strcmp(parts[0], "deny") == 0)
        rule->action = NF_ACTION_DENY;
    else
        return NF_RULE_BAD_ACTION;

    if (strcmp(parts[1], "in") == 0)
        rule->direction = NF_DIR_IN;
    else if (strcmp(parts[1], "out") == 0)
        rule->direction = NF_DIR_OUT;
    else
        return NF_RULE_BAD_DIRECTION;

    if (strcmp(parts[2], "*") == 0)
        rule->family = NF_RULE_AF_ANY;
    else if (strcmp(parts[2], "ipv4") == 0)
        rule->family = NF_RULE_AF_IPV4;
    else if (strcmp(parts[2], "ipv6") == 0)
        rule->family = NF_RULE_AF_IPV6;
    else
        return NF_RULE_BAD_FAMILY;

    if (strcmp(parts[3], "*") == 0 ||
        strcmp(parts[3], "any") == 0)
        rule->protocol = NF_PROTO_ANY;
    else if (strcmp(parts[3], "tcp") == 0)
        rule->protocol = NF_PROTO_TCP;
    else if (strcmp(parts[3], "udp") == 0)
        rule->protocol = NF_PROTO_UDP;
    else if (strcmp(parts[3], "icmp") == 0)
        rule->protocol = NF_PROTO_ICMP;
    else if (strcmp(parts[3], "icmp6") == 0)
        rule->protocol = NF_PROTO_ICMPV6;
    else
        return NF_RULE_BAD_PROTOCOL;

    nf_rule_result parsed =
        nf_parse_cidr(parts[4], &rule->source);
    if (parsed != NF_RULE_OK)
        return parsed;

    parsed = nf_parse_port_range(parts[5],
                                 &rule->source_ports);
    if (parsed != NF_RULE_OK)
        return parsed;

    parsed = nf_parse_cidr(parts[6],
                           &rule->destination);
    if (parsed != NF_RULE_OK)
        return parsed;

    parsed = nf_parse_port_range(parts[7],
                                 &rule->destination_ports);
    if (parsed != NF_RULE_OK)
        return parsed;

    if (strcmp(parts[8], "*") == 0) {
        rule->any_interface = 1;
    } else {
        errno = 0;
        char *end = NULL;
        unsigned long value = strtoul(parts[8], &end, 10);
        if (errno || !end || *end != '\0' ||
            value == 0 || value > UINT32_MAX)
            return NF_RULE_BAD_INTERFACE;
        rule->interface_id = (uint32_t)value;
    }

    if (rule->family != NF_RULE_AF_ANY) {
        if (!rule->source.any &&
            rule->source.family != rule->family)
            return NF_RULE_BAD_FAMILY;
        if (!rule->destination.any &&
            rule->destination.family != rule->family)
            return NF_RULE_BAD_FAMILY;
    }

    return NF_RULE_OK;
}

const char *nf_rule_result_name(nf_rule_result result) {
    switch (result) {
    case NF_RULE_OK: return "OK";
    case NF_RULE_BAD_INPUT: return "BAD_INPUT";
    case NF_RULE_BAD_ACTION: return "BAD_ACTION";
    case NF_RULE_BAD_DIRECTION: return "BAD_DIRECTION";
    case NF_RULE_BAD_FAMILY: return "BAD_FAMILY";
    case NF_RULE_BAD_PROTOCOL: return "BAD_PROTOCOL";
    case NF_RULE_BAD_CIDR: return "BAD_CIDR";
    case NF_RULE_BAD_PORT: return "BAD_PORT";
    case NF_RULE_BAD_INTERFACE: return "BAD_INTERFACE";
    case NF_RULE_TOO_MANY: return "TOO_MANY";
    case NF_RULE_OOM: return "OOM";
    default: return "UNKNOWN";
    }
}
