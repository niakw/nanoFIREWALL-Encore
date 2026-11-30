#ifndef NANOFIREWALL_PS5_SNAPSHOT_SOURCE_H
#define NANOFIREWALL_PS5_SNAPSHOT_SOURCE_H

#include "config.h"
#include "interface_addresses.h"
#include "interface_trust.h"
#include "route_snapshot.h"
#include "runtime_core.h"
#include <stddef.h>
#include <stdint.h>

#define NF_PS5_MAX_ROUTES 8192u
#define NF_PS5_MAX_INTERFACES 64u
#define NF_PS5_MAX_ADDRESSES 128u
#define NF_PS5_MAX_ROUTE_DUMP_BYTES (4u * 1024u * 1024u)

typedef struct {
    nf_config config;
    nf_route routes[NF_PS5_MAX_ROUTES];
    nf_route_network_detail details[NF_PS5_MAX_ROUTES];
    nf_interface_meta interfaces[NF_PS5_MAX_INTERFACES];
    nf_interface_address_record addresses[NF_PS5_MAX_ADDRESSES];
    uint32_t trusted_route_ifindices[NF_CONFIG_MAX_TRUSTED_INTERFACES];
    size_t route_count;
    size_t interface_count;
    size_t address_count;
    size_t trusted_count;
    nf_environment environment;
} nf_ps5_snapshot_source;

void nf_ps5_snapshot_source_init(nf_ps5_snapshot_source *source,
                                 const nf_config *config);

void nf_ps5_probe_snapshot_readonly(nf_ps5_snapshot_source *source);

/* runtime-core collector callback */
int nf_ps5_collect_snapshot(void *ctx, nf_runtime_snapshot *snapshot);

/* Current-context local scope; env intentionally not certified. */
int nf_ps5_collect_packet_scope(void *ctx,nf_runtime_snapshot *snapshot);

/*
 * Read-only startup census for every mode, BEFORE any IPFW/route mutation.
 * Maps each observed interface to its IPv4/IPv6 addresses and route kinds.
 * It neither creates interfaces nor removes routes; packet hook coverage
 * must be qualified separately.
 */
int nf_ps5_network_inventory_startup(nf_ps5_snapshot_source *source,
                                     uint64_t *signature);

/*
 * Read-only topology change detector. Returns 1 when interface, address,
 * or route inventory changed, 0 if equal, -1 on an incomplete snapshot.
 * No firewall mutation and no claim of packet interception.
 */
int nf_ps5_network_inventory_poll(nf_ps5_snapshot_source *source,
                                  uint64_t *signature);

/* Independent interface/address topology fingerprint: never includes the
 * thousands of selective RTF_REJECT routes. It cannot certify IPFW packet
 * hooks or Sony native routing-path interception. */
uint64_t nf_ps5_network_interface_signature(const nf_ps5_snapshot_source *source);

/* Read-only: rebuild live interface/address identities without a full route
 * dump, even with 8,192 owned reject prefixes in the route table. Returns
 * 0 unchanged, 1 changed, -1 if a complete census cannot be obtained. */
int nf_ps5_network_interfaces_poll(nf_ps5_snapshot_source *source,
                                   uint64_t *signature);

/* default-route backend verification callback */
int nf_ps5_verify_route_isolation(void *ctx);

#endif
