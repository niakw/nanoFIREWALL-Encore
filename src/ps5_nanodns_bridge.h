#ifndef NANOFIREWALL_PS5_NANODNS_BRIDGE_H
#define NANOFIREWALL_PS5_NANODNS_BRIDGE_H

#include "dns_feed_wire.h"
#include "dns_observation.h"
#include <stddef.h>
#include <stdint.h>

#define NF_PS5_DNS_FEED_PATH "/data/nanofirewall/dns-feed.sock"
#define NF_PS5_NANODNS_PORT 53u
#define NF_PS5_NANODNS_INTERNAL_SOURCE_PORT 54053u
#define NF_PS5_NANODNS_TIMEOUT_MS 350u

typedef struct {
    int feed_fd;
    uint64_t last_feed_sequence;
    uint32_t query_sequence;
    char feed_path[256];
} nf_ps5_nanodns_bridge;

int nf_ps5_nanodns_bridge_init(nf_ps5_nanodns_bridge *bridge,
                               const char *feed_path);
void nf_ps5_nanodns_bridge_fini(nf_ps5_nanodns_bridge *bridge);

/* Non-blocking. Returns 1 for one valid new hostname, 0 when no record is
 * pending, -1 on malformed/corrupt I/O. */
int nf_ps5_nanodns_feed_receive(nf_ps5_nanodns_bridge *bridge,
                                char hostname[NF_DOMAIN_PATTERN_MAX + 1u]);

/* Independent localhost resolver used by dns_observation.c. */
int nf_ps5_nanodns_resolve(void *ctx,
                           const char *hostname,
                           nf_dns_resolution *resolution);

/* Proves a local nanoDNS-like resolver is currently answering a mandatory
 * locally blocked name. No WAN query is required for this probe. */
int nf_ps5_nanodns_companion_available(void *ctx);

#endif
