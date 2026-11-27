#ifndef NANOFIREWALL_IPFW_REQUEST_PS5_H
#define NANOFIREWALL_IPFW_REQUEST_PS5_H

#include "ipfw_encode_ps5.h"
#include <stddef.h>
#include <stdint.h>

#define NF_IPFW_REQUEST_MAX_BYTES 1024u

typedef enum {
    NF_IPFW_REQUEST_OK=0,
    NF_IPFW_REQUEST_BAD_INPUT,
    NF_IPFW_REQUEST_ENCODE_FAILED,
    NF_IPFW_REQUEST_BUFFER_TOO_SMALL,
    NF_IPFW_REQUEST_OVERFLOW
} nf_ipfw_request_result;

/* Builds a FreeBSD 11.4 IP_FW3/IP_FW_XADD request for one rule.
 * No socket calls are made. */
nf_ipfw_request_result nf_ipfw_build_add_request_ps5(
    const nf_ipfw_plan_rule *rule,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size);

/* Builds an exact rule-number IP_FW3/IP_FW_XDEL range request.
 * No socket calls are made. */
nf_ipfw_request_result nf_ipfw_build_delete_request_ps5(
    uint16_t rule_number,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size);

const char *nf_ipfw_request_result_name(nf_ipfw_request_result result);

#endif
