#ifndef NANOFIREWALL_ROUTE_CONTAINMENT_PS5_H
#define NANOFIREWALL_ROUTE_CONTAINMENT_PS5_H

#include <stddef.h>
#include <stdint.h>

typedef int (*nf_route_net_init_fn)(void);
typedef int (*nf_route_net_term_fn)(void);
typedef int (*nf_route_get_v4_fn)(uint32_t *);
typedef int (*nf_route_del_v4_fn)(void);
typedef int (*nf_route_set_v4_fn)(const uint32_t *);
typedef int (*nf_route_get_v6_fn)(uint8_t *);
typedef int (*nf_route_del_v6_fn)(void);
typedef int (*nf_route_set_v6_fn)(int,const uint8_t *);
typedef int (*nf_route_name_to_index_fn)(uint32_t);

typedef struct {
    void *module;
    nf_route_net_init_fn net_init;
    nf_route_net_term_fn net_term;
    nf_route_get_v4_fn get4;
    nf_route_del_v4_fn del4;
    nf_route_set_v4_fn set4;
    nf_route_get_v6_fn get6;
    nf_route_del_v6_fn del6;
    nf_route_set_v6_fn set6;
    nf_route_name_to_index_fn name_to_index;
    uint32_t gateway4;
    uint8_t gateway6[16];
    uint32_t native6;
    uint32_t route_ifindex4;
    uint32_t route_ifindex6;
    /* Extra identity check across interface reuse during Wi-Fi/Ethernet
     * changes. Names do not establish trusted-LAN scope by themselves. */
    char route_ifname4[32];
    char route_ifname6[32];
    uint8_t initial4;
    uint8_t initial6;
    uint8_t net_initialized;
    uint8_t opened;
    uint8_t removed4;
    uint8_t removed6;
    size_t selective_last_gateway4;
    size_t selective_last_gateway6;
    uint8_t selective_log_valid;
    uint8_t compromised;
} nf_route_containment_ps5;

/*
 * Firmware-agnostic no-internet containment.
 * Native return values are diagnostic only: success is established from
 * PF_ROUTE state before/after each mutation and exact getter restoration.
 */
int nf_route_containment_ps5_open(nf_route_containment_ps5 *ctx);
int nf_route_containment_ps5_enforce(nf_route_containment_ps5 *ctx);
int nf_route_containment_ps5_reconcile(nf_route_containment_ps5 *ctx);
int nf_route_containment_ps5_reconcile_defaults_only(nf_route_containment_ps5 *ctx);
int nf_route_containment_ps5_restore(nf_route_containment_ps5 *ctx);
int nf_route_containment_ps5_close(nf_route_containment_ps5 *ctx);

#endif
