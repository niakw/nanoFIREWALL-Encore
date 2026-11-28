#ifndef NANOFIREWALL_RULE_ENGINE_H
#define NANOFIREWALL_RULE_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#define NF_RULE_MAX_ENTRIES 4096u
/* Portable/native compact destination-table software ceiling. This is
 * intentionally separate from rule count and is not a qualified PS5 kernel
 * limit; hardware qualification remains a distinct gate. */
#define NF_CIDR_TABLE_MAX_ENTRIES 8192u

typedef enum { NF_DIR_IN=1, NF_DIR_OUT=2 } nf_direction;
typedef enum { NF_ACTION_ALLOW=1, NF_ACTION_DENY=2 } nf_action;
typedef enum { NF_RULE_AF_ANY=0, NF_RULE_AF_IPV4=4, NF_RULE_AF_IPV6=6 } nf_rule_family;
typedef enum { NF_PROTO_ANY=0, NF_PROTO_TCP=6, NF_PROTO_UDP=17, NF_PROTO_ICMP=1, NF_PROTO_ICMPV6=58 } nf_protocol;

typedef struct {
    nf_rule_family family;
    uint8_t address[16];
    uint8_t prefix_length;
    uint8_t any;
} nf_cidr;

typedef struct {
    uint16_t first;
    uint16_t last;
    uint8_t any;
} nf_port_range;

typedef struct {
    nf_action action;
    nf_direction direction;
    nf_rule_family family;
    nf_protocol protocol;
    nf_cidr source;
    nf_port_range source_ports;
    nf_cidr destination;
    nf_port_range destination_ports;
    uint32_t interface_id;
    uint8_t any_interface;
} nf_filter_rule;

typedef struct {
    nf_direction direction;
    nf_rule_family family;
    nf_protocol protocol;
    uint8_t source[16];
    uint8_t destination[16];
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t interface_id;
} nf_flow;

typedef struct {
    nf_action default_in;
    nf_action default_out;
    nf_filter_rule *rules;
    size_t rule_count;
    size_t rule_capacity;
} nf_rule_set;

typedef enum {
    NF_RULE_OK=0,
    NF_RULE_BAD_INPUT,
    NF_RULE_BAD_ACTION,
    NF_RULE_BAD_DIRECTION,
    NF_RULE_BAD_FAMILY,
    NF_RULE_BAD_PROTOCOL,
    NF_RULE_BAD_CIDR,
    NF_RULE_BAD_PORT,
    NF_RULE_BAD_INTERFACE,
    NF_RULE_TOO_MANY,
    NF_RULE_OOM
} nf_rule_result;

void nf_rule_set_init(nf_rule_set *set, nf_action default_in, nf_action default_out);
void nf_rule_set_free(nf_rule_set *set);
nf_rule_result nf_rule_set_add(nf_rule_set *set, const nf_filter_rule *rule);
nf_action nf_rule_evaluate(const nf_rule_set *set, const nf_flow *flow, size_t *matched_index);

nf_rule_result nf_parse_cidr(const char *text, nf_cidr *cidr);
nf_rule_result nf_parse_port_range(const char *text, nf_port_range *range);
nf_rule_result nf_parse_rule_line(const char *text, nf_filter_rule *rule);
const char *nf_rule_result_name(nf_rule_result result);

#endif
