#ifndef NANOFIREWALL_IPFW_REQUEST_PS5_H
#define NANOFIREWALL_IPFW_REQUEST_PS5_H

#include "ipfw_encode_ps5.h"
#include "ipfw_plan.h"
#include <stddef.h>
#include <stdint.h>

#define NF_IPFW_REQUEST_MAX_BYTES (4u * 1024u * 1024u)

typedef enum {
    NF_IPFW_REQUEST_OK=0,
    NF_IPFW_REQUEST_BAD_INPUT,
    NF_IPFW_REQUEST_ENCODE_FAILED,
    NF_IPFW_REQUEST_BUFFER_TOO_SMALL,
    NF_IPFW_REQUEST_OVERFLOW
} nf_ipfw_request_result;

/* Builds one FreeBSD 11.4 IP_FW3/IP_FW_XADD request containing the complete
 * ordered plan, with every rule assigned to ipfw_set. No socket calls. */
nf_ipfw_request_result nf_ipfw_build_add_plan_request_ps5(
    const nf_ipfw_plan *plan,
    uint8_t ipfw_set,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size);

/* Convenience single-rule request in set 0. */
nf_ipfw_request_result nf_ipfw_build_add_request_ps5(
    const nf_ipfw_plan_rule *rule,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size);

/* Exact rule-number IP_FW_XDEL request. */
nf_ipfw_request_result nf_ipfw_build_delete_request_ps5(
    uint16_t rule_number,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size);

/* Delete exactly one rule in an explicitly owned set. */
nf_ipfw_request_result nf_ipfw_build_delete_owned_rule_request_ps5(uint8_t set,uint16_t number,uint8_t *buffer,size_t capacity,size_t *request_size);

/* Delete all rules owned by one non-reserved IPFW set. */
nf_ipfw_request_result nf_ipfw_build_delete_set_request_ps5(
    uint8_t ipfw_set,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size);

/* Disable/enable IPFW sets atomically. Masks must not overlap. */
nf_ipfw_request_result nf_ipfw_build_set_enable_request_ps5(
    uint32_t disable_mask,
    uint32_t enable_mask,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size);

/* Swap two non-reserved IPFW sets. */
nf_ipfw_request_result nf_ipfw_build_set_swap_request_ps5(
    uint8_t first_set,
    uint8_t second_set,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size);

const char *nf_ipfw_request_result_name(nf_ipfw_request_result result);

#endif
