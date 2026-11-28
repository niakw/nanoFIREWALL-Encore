#ifndef NANOFIREWALL_IPFW_DUMP_H
#define NANOFIREWALL_IPFW_DUMP_H

#include <stddef.h>
#include <stdint.h>

#define NF_IPFW_DUMP_RULE_MAX 8192u
#define NF_IPFW_DUMP_CFG_STATIC 0x01u
#define NF_IPFW_DUMP_CFG_COUNTERS 0x04u

typedef struct {
    uint16_t act_ofs;
    uint16_t cmd_len;
    uint8_t set;
    uint8_t flags;
    uint32_t rule_number;
    uint32_t rule_id;
    uint64_t packets, bytes;
    uint32_t last_match;
    uint8_t has_counters;
    const uint8_t *commands;
    size_t command_bytes;
} nf_ipfw_dump_rule_view;

typedef struct {
    uint32_t enabled_set_mask;
    const uint8_t *buffer;
    size_t buffer_size;
    nf_ipfw_dump_rule_view *rules;
    size_t rule_count;
} nf_ipfw_dump;

typedef enum {
    NF_IPFW_DUMP_OK=0,
    NF_IPFW_DUMP_BAD_INPUT,
    NF_IPFW_DUMP_TRUNCATED,
    NF_IPFW_DUMP_BAD_HEADER,
    NF_IPFW_DUMP_UNSUPPORTED_FLAGS,
    NF_IPFW_DUMP_BAD_TLV,
    NF_IPFW_DUMP_BAD_RULE,
    NF_IPFW_DUMP_TOO_MANY_RULES,
    NF_IPFW_DUMP_CAPACITY
} nf_ipfw_dump_result;

/* Parse a FreeBSD 11.4 IP_FW_XGET static-rule response. The returned command
 * pointers alias the caller's immutable buffer. Counter-bearing dumps are
 * deliberately rejected because nanoFirewall requests static rules only. */
nf_ipfw_dump_result nf_ipfw_dump_parse(
    const uint8_t *buffer,
    size_t length,
    nf_ipfw_dump_rule_view *rule_storage,
    size_t rule_capacity,
    nf_ipfw_dump *dump);

/* Separate strict counter-bearing XGET parser; never used to accept a
 * counter response in the static verification path. */
nf_ipfw_dump_result nf_ipfw_dump_parse_counters(const uint8_t *,size_t,
    nf_ipfw_dump_rule_view *,size_t,nf_ipfw_dump *);
/* One reserved default rule, no foreign rules, staging disabled.
 * This checks control-plane ownership, not packet effects. */
int nf_ipfw_dump_owned_chain(const nf_ipfw_dump *,uint8_t active,uint8_t staging,uint8_t reserved,uint32_t default_number);
size_t nf_ipfw_dump_count_set(const nf_ipfw_dump *dump,uint8_t set);

const nf_ipfw_dump_rule_view *nf_ipfw_dump_find(
    const nf_ipfw_dump *dump,
    uint8_t set,
    uint32_t rule_number);

const char *nf_ipfw_dump_result_name(nf_ipfw_dump_result result);

#endif
