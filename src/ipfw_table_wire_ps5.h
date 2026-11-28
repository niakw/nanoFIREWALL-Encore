#ifndef NF_IPFW_TABLE_WIRE_PS5_H
#define NF_IPFW_TABLE_WIRE_PS5_H
#include "ipfw_table_plan.h"
/* Offline ABI encoder only. Batch size is a software ceiling, NOT a
 * qualified PS5 kernel limit. No socket calls anywhere in this module. */
#define NF_IPFW_TABLE_BATCH_MAX 256u
#define NF_IPFW_TABLE_NAME "nanofirewall_ip_v1"
int nf_ipfw_table_create_wire(uint8_t set,void *buf,size_t cap,size_t *used);
int nf_ipfw_table_add_wire(uint8_t set,const nf_cidr *entries,size_t count,void *buf,size_t cap,size_t *used);
int nf_ipfw_table_add_reply_ok(uint8_t set,const nf_cidr *entries,size_t count,const void *buf,size_t size);
int nf_ipfw_table_list_wire(uint8_t set,void *buf,size_t cap,size_t *used);
int nf_ipfw_table_find_wire(uint8_t set,const nf_cidr *entry,void *buf,size_t cap,size_t *used);
int nf_ipfw_table_find_reply_ok(uint8_t set,const nf_cidr *entry,const void *buf,size_t size);
int nf_ipfw_table_destroy_wire(uint8_t set,void *buf,size_t cap,size_t *used);
int nf_ipfw_table_lookup_direction_wire_log(uint8_t,uint16_t,nf_action,nf_direction,uint32_t,void *,size_t,size_t *);
int nf_ipfw_table_lookup_direction_wire(uint8_t set,uint16_t number,nf_action action,nf_direction direction,void *buf,size_t cap,size_t *used);
int nf_ipfw_table_lookup_wire(uint8_t set,uint16_t number,nf_action action,void *buf,size_t cap,size_t *used);
int nf_ipfw_table_list_reply_ok(uint8_t set,const nf_cidr *entries,size_t count,const void *buf,size_t size,uint32_t *kernel_index);
#endif
