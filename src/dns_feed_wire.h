#ifndef NANOFIREWALL_DNS_FEED_WIRE_H
#define NANOFIREWALL_DNS_FEED_WIRE_H

#include "domain_list.h"
#include <stddef.h>
#include <stdint.h>

#define NF_DNS_FEED_WIRE_SIZE 280u
#define NF_DNS_FEED_SCHEMA 1u

typedef struct {
    uint64_t sequence;
    char hostname[NF_DOMAIN_PATTERN_MAX + 1u];
} nf_dns_feed_record;

typedef enum {
    NF_DNS_FEED_OK=0,
    NF_DNS_FEED_BAD_SIZE,
    NF_DNS_FEED_BAD_MAGIC,
    NF_DNS_FEED_BAD_VERSION,
    NF_DNS_FEED_BAD_RESERVED,
    NF_DNS_FEED_BAD_CHECKSUM,
    NF_DNS_FEED_BAD_SEQUENCE,
    NF_DNS_FEED_REPLAY,
    NF_DNS_FEED_BAD_HOSTNAME
} nf_dns_feed_result;

nf_dns_feed_result nf_dns_feed_encode(
    const nf_dns_feed_record *record,
    uint8_t wire[NF_DNS_FEED_WIRE_SIZE]);

nf_dns_feed_result nf_dns_feed_decode(
    const uint8_t *wire,
    size_t length,
    uint64_t previous_sequence,
    nf_dns_feed_record *record);

const char *nf_dns_feed_result_name(nf_dns_feed_result result);

#endif
