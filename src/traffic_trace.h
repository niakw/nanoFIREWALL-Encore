#ifndef NF_TRAFFIC_TRACE_H
#define NF_TRAFFIC_TRACE_H
#include "ipfw_table_plan.h"
typedef struct {
    nf_flow flow;
    int ports_known;
    const uint8_t *dns;
    size_t dns_size;
} nf_traffic_packet;
/* Ethernet=1, BSD NULL=0, raw IP=12. No payload persistence. */
int nf_traffic_decode(const uint8_t *,size_t,unsigned,nf_direction,nf_traffic_packet *);
int nf_traffic_dns_name(const uint8_t *,size_t,char *,size_t,uint16_t *);
nf_action nf_traffic_expected(const nf_ipfw_table_plan *,const nf_traffic_packet *,uint16_t *);
#endif
