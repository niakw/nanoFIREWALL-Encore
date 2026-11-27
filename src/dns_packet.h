#ifndef NANOFIREWALL_DNS_PACKET_H
#define NANOFIREWALL_DNS_PACKET_H

#include "dns_observation.h"
#include <stddef.h>
#include <stdint.h>

#define NF_DNS_PACKET_MAX 4096u
#define NF_DNS_NAME_MAX 253u
#define NF_DNS_ANSWER_MAX 64u
#define NF_DNS_CNAME_DEPTH_MAX 16u

typedef enum {
    NF_DNS_PACKET_OK=0,
    NF_DNS_PACKET_BAD_INPUT,
    NF_DNS_PACKET_BAD_NAME,
    NF_DNS_PACKET_TOO_SMALL,
    NF_DNS_PACKET_MALFORMED,
    NF_DNS_PACKET_UNRELATED,
    NF_DNS_PACKET_RCODE,
    NF_DNS_PACKET_TOO_MANY,
    NF_DNS_PACKET_NO_ADDRESS
} nf_dns_packet_result;

nf_dns_packet_result nf_dns_build_query(
    const char *hostname,
    uint16_t qtype,
    uint16_t transaction_id,
    uint8_t *packet,
    size_t capacity,
    size_t *packet_size);

nf_dns_packet_result nf_dns_parse_resolution(
    const uint8_t *packet,
    size_t packet_size,
    const char *hostname,
    uint16_t qtype,
    uint16_t transaction_id,
    nf_dns_resolution *resolution);

const char *nf_dns_packet_result_name(nf_dns_packet_result result);

#endif
