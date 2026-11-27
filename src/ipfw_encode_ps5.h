#ifndef NANOFIREWALL_IPFW_ENCODE_PS5_H
#define NANOFIREWALL_IPFW_ENCODE_PS5_H

#include "ipfw_plan.h"
#include <stddef.h>
#include <stdint.h>

#define NF_IPFW_ENCODE_MAX_BYTES 512u

typedef enum {
    NF_IPFW_ENCODE_OK=0,
    NF_IPFW_ENCODE_BAD_INPUT,
    NF_IPFW_ENCODE_BUFFER_TOO_SMALL,
    NF_IPFW_ENCODE_UNSUPPORTED_INTERFACE,
    NF_IPFW_ENCODE_BAD_OPERATION,
    NF_IPFW_ENCODE_OVERFLOW
} nf_ipfw_encode_result;

/*
 * Encodes one semantic plan rule into FreeBSD 11.4 ip_fw_rule bytes.
 * This function does not open a socket and cannot install/delete rules.
 */
nf_ipfw_encode_result nf_ipfw_encode_rule_ps5_set(
    const nf_ipfw_plan_rule *plan_rule,
    uint8_t ipfw_set,
    uint8_t *buffer,
    size_t capacity,
    size_t *encoded_size);

nf_ipfw_encode_result nf_ipfw_encode_rule_ps5(
    const nf_ipfw_plan_rule *plan_rule,
    uint8_t *buffer,
    size_t capacity,
    size_t *encoded_size);

const char *nf_ipfw_encode_result_name(nf_ipfw_encode_result result);

#endif
