#ifndef NANOFIREWALL_FILTER_CAPS_H
#define NANOFIREWALL_FILTER_CAPS_H

#include "rule_engine.h"
#include <stdint.h>

enum {
    NF_FILTER_CAP_INBOUND        = 1u << 0,
    NF_FILTER_CAP_OUTBOUND       = 1u << 1,
    NF_FILTER_CAP_IPV4           = 1u << 2,
    NF_FILTER_CAP_IPV6           = 1u << 3,
    NF_FILTER_CAP_PROTOCOL       = 1u << 4,
    NF_FILTER_CAP_PORTS          = 1u << 5,
    NF_FILTER_CAP_PREFIX         = 1u << 6,
    NF_FILTER_CAP_INTERFACE      = 1u << 7,
    NF_FILTER_CAP_ORDERED_RULES  = 1u << 8,
    NF_FILTER_CAP_DEFAULT_ALLOW  = 1u << 9,
    NF_FILTER_CAP_DEFAULT_DENY   = 1u << 10,
    NF_FILTER_CAP_DYNAMIC_DNS_SET = 1u << 11,
    NF_FILTER_CAP_DNS_OBSERVATION = 1u << 12
};

typedef struct {
    uint32_t capabilities;
} nf_filter_backend_caps;

typedef enum {
    NF_FILTER_COMPILE_OK=0,
    NF_FILTER_COMPILE_BAD_POLICY,
    NF_FILTER_COMPILE_DIRECTION_UNSUPPORTED,
    NF_FILTER_COMPILE_FAMILY_UNSUPPORTED,
    NF_FILTER_COMPILE_PROTOCOL_UNSUPPORTED,
    NF_FILTER_COMPILE_PORT_UNSUPPORTED,
    NF_FILTER_COMPILE_PREFIX_UNSUPPORTED,
    NF_FILTER_COMPILE_INTERFACE_UNSUPPORTED,
    NF_FILTER_COMPILE_ORDER_UNSUPPORTED,
    NF_FILTER_COMPILE_DEFAULT_UNSUPPORTED
} nf_filter_compile_result;

nf_filter_compile_result nf_filter_policy_supported(
    const nf_rule_set *rules,
    const nf_filter_backend_caps *backend);

nf_filter_compile_result nf_filter_table_supported(
    const nf_cidr *entries,size_t count,
    const nf_filter_backend_caps *backend);

const char *nf_filter_compile_result_name(nf_filter_compile_result result);

#endif
