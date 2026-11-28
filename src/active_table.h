#ifndef NF_ACTIVE_TABLE_H
#define NF_ACTIVE_TABLE_H

#include "config.h"
#include "rule_engine.h"
#include <stddef.h>
#include <stdint.h>

/* Portable prepared final destination table. It contains no native IPFW
 * structs, no LAN/interface state and no instruction to mutate the kernel. */
#define NF_ACTIVE_TABLE_MAX NF_CONFIG_MAX_BYTES

int nf_active_table_encode(
    nf_mode mode,
    const void *official,size_t official_size,
    const void *custom,size_t custom_size,int custom_present,
    uint64_t prepared_at_wall,uint64_t valid_until_wall,
    const nf_cidr *entries,size_t count,
    char **out,size_t *out_size);

int nf_active_table_decode(
    nf_mode mode,
    const void *official,size_t official_size,
    const void *custom,size_t custom_size,int custom_present,
    uint64_t now_wall,
    const void *data,size_t size,
    nf_cidr **entries,size_t *count,nf_action *action);

#endif
