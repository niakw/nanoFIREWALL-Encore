#include "ipfw_dump.h"

#include <string.h>

enum {
    CFG_HEADER_SIZE=32,
    CFG_SET_MASK=8,
    CFG_FLAGS=16,
    CFG_SIZE=20,

    TLV_HEADER_SIZE=8,
    CTLV_SIZE=16,
    TLV_TYPE=0,
    TLV_LENGTH=4,
    CTLV_COUNT=8,

    RULE_HEADER_SIZE=16,
    RULE_ACT_OFS=0,
    RULE_CMD_LEN=2,
    RULE_SET=6,
    RULE_FLAGS=7,
    RULE_NUMBER=8,
    RULE_COMMANDS=16,

    IPFW_TLV_TBLNAME_LIST_WIRE=2,
    IPFW_TLV_RULE_LIST_WIRE=3,
    IPFW_TLV_RULE_ENT_WIRE=7
};

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p) {
    return (uint64_t)get32(p)|((uint64_t)get32(p+4)<<32);
}
static size_t align8(size_t value) {
    if (value > SIZE_MAX - 7u)
        return 0;
    return (value + 7u) & ~(size_t)7u;
}

static int valid_tlv(const uint8_t *buffer,size_t total,
                     size_t offset,size_t min_length,
                     uint32_t *length) {
    if (offset > total || total - offset < TLV_HEADER_SIZE)
        return 0;
    uint32_t n=get32(buffer+offset+TLV_LENGTH);
    if (n<min_length || (n&7u)!=0 ||
        n>total-offset)
        return 0;
    *length=n;
    return 1;
}

static nf_ipfw_dump_result parse_dump(
    const uint8_t *buffer,
    size_t length,
    nf_ipfw_dump_rule_view *storage,
    size_t capacity,
    nf_ipfw_dump *dump, int counters) {
    if (!buffer || !dump || (!storage && capacity))
        return NF_IPFW_DUMP_BAD_INPUT;
    memset(dump,0,sizeof(*dump));

    if (length<CFG_HEADER_SIZE)
        return NF_IPFW_DUMP_TRUNCATED;

    uint32_t declared=get32(buffer+CFG_SIZE);
    if (declared<CFG_HEADER_SIZE || declared>length)
        return NF_IPFW_DUMP_BAD_HEADER;

    uint32_t flags=get32(buffer+CFG_FLAGS);
    if (flags!=(NF_IPFW_DUMP_CFG_STATIC|(counters?NF_IPFW_DUMP_CFG_COUNTERS:0u)))
        return NF_IPFW_DUMP_UNSUPPORTED_FLAGS;

    size_t offset=CFG_HEADER_SIZE;
    uint32_t tlv_length=0;

    /* Object-name list is legal but nanoFirewall rules currently do not use
     * named objects. Parse/skip it structurally without interpreting names. */
    if (offset<declared) {
        if (!valid_tlv(buffer,declared,offset,CTLV_SIZE,&tlv_length))
            return NF_IPFW_DUMP_BAD_TLV;
        uint16_t type=get16(buffer+offset+TLV_TYPE);
        if (type==IPFW_TLV_TBLNAME_LIST_WIRE) {
            offset+=tlv_length;
        }
    }

    if (offset>=declared ||
        !valid_tlv(buffer,declared,offset,CTLV_SIZE,&tlv_length) ||
        get16(buffer+offset+TLV_TYPE)!=IPFW_TLV_RULE_LIST_WIRE)
        return NF_IPFW_DUMP_BAD_TLV;

    uint32_t expected_count=get32(buffer+offset+CTLV_COUNT);
    if (expected_count>NF_IPFW_DUMP_RULE_MAX)
        return NF_IPFW_DUMP_TOO_MANY_RULES;
    if (expected_count>capacity)
        return NF_IPFW_DUMP_CAPACITY;

    size_t list_end=offset+tlv_length;
    size_t cursor=offset+CTLV_SIZE;
    size_t count=0;
    while (cursor<list_end) {
        uint32_t entry_length=0;
        if (!valid_tlv(buffer,list_end,cursor,
                       TLV_HEADER_SIZE+RULE_HEADER_SIZE+4u,
                       &entry_length) ||
            get16(buffer+cursor+TLV_TYPE)!=IPFW_TLV_RULE_ENT_WIRE)
            return NF_IPFW_DUMP_BAD_RULE;

        const uint8_t *counter=buffer+cursor+TLV_HEADER_SIZE;
        size_t prefix=counters?24u:0u;
        size_t payload=entry_length-TLV_HEADER_SIZE;
        if(payload<prefix+RULE_HEADER_SIZE+4u)return NF_IPFW_DUMP_BAD_RULE;
        if(counters&&(get16(counter)!=24u||counter[2]!=0u))return NF_IPFW_DUMP_BAD_RULE;
        const uint8_t *rule=counter+prefix;
        payload-=prefix;
        uint16_t act_ofs=get16(rule+RULE_ACT_OFS);
        uint16_t cmd_len=get16(rule+RULE_CMD_LEN);
        if (cmd_len==0 || act_ofs>=cmd_len)
            return NF_IPFW_DUMP_BAD_RULE;

        size_t raw_rule_size=RULE_HEADER_SIZE+(size_t)cmd_len*4u;
        size_t aligned_rule_size=align8(raw_rule_size);
        if (!aligned_rule_size ||
            payload!=aligned_rule_size ||
            raw_rule_size>payload)
            return NF_IPFW_DUMP_BAD_RULE;

        if (count>=expected_count || count>=capacity)
            return NF_IPFW_DUMP_BAD_RULE;

        storage[count]=(nf_ipfw_dump_rule_view){
            .act_ofs=act_ofs,
            .cmd_len=cmd_len,
            .set=rule[RULE_SET],
            .flags=rule[RULE_FLAGS],
            .rule_number=get32(rule+RULE_NUMBER),
            .rule_id=get32(rule+12),
            .has_counters=(uint8_t)counters,
            .packets=counters?get64(counter+8):0,
            .bytes=counters?get64(counter+16):0,
            .last_match=counters?get32(counter+4):0,
            .commands=rule+RULE_COMMANDS,
            .command_bytes=(size_t)cmd_len*4u
        };
        ++count;
        cursor+=entry_length;
    }

    if (cursor!=list_end || count!=expected_count ||
        list_end!=declared)
        return NF_IPFW_DUMP_BAD_TLV;

    dump->enabled_set_mask=get32(buffer+CFG_SET_MASK);
    dump->buffer=buffer;
    dump->buffer_size=declared;
    dump->rules=storage;
    dump->rule_count=count;
    return NF_IPFW_DUMP_OK;
}

nf_ipfw_dump_result nf_ipfw_dump_parse(const uint8_t *b,size_t n,
    nf_ipfw_dump_rule_view *v,size_t cap,nf_ipfw_dump *d) {
    return parse_dump(b,n,v,cap,d,0);
}
nf_ipfw_dump_result nf_ipfw_dump_parse_counters(const uint8_t *b,size_t n,
    nf_ipfw_dump_rule_view *v,size_t cap,nf_ipfw_dump *d) {
    return parse_dump(b,n,v,cap,d,1);
}
int nf_ipfw_dump_owned_chain(const nf_ipfw_dump *d,uint8_t active,uint8_t staging,uint8_t reserved,uint32_t default_number) {
    if(!d||!d->rules||active>=32||staging>=32||reserved>=32||
       active==staging||active==reserved||staging==reserved||
       !(d->enabled_set_mask&((uint32_t)1u<<active))||
       (d->enabled_set_mask&((uint32_t)1u<<staging)))return 0;
    size_t defaults=0;
    for(size_t i=0;i<d->rule_count;++i) {
        const nf_ipfw_dump_rule_view *r=&d->rules[i];
        if(r->set==reserved&&r->rule_number==default_number){++defaults;continue;}
        if(r->set!=active&&r->set!=staging)return 0;
        if(r->rule_number>=default_number)return 0;
    }
    return defaults==1;
}
size_t nf_ipfw_dump_count_set(const nf_ipfw_dump *dump,uint8_t set) {
    if (!dump)
        return 0;
    size_t count=0;
    for (size_t i=0;i<dump->rule_count;++i)
        if (dump->rules[i].set==set)
            ++count;
    return count;
}

const nf_ipfw_dump_rule_view *nf_ipfw_dump_find(
    const nf_ipfw_dump *dump,
    uint8_t set,
    uint32_t rule_number) {
    if (!dump)
        return NULL;
    for (size_t i=0;i<dump->rule_count;++i)
        if (dump->rules[i].set==set &&
            dump->rules[i].rule_number==rule_number)
            return &dump->rules[i];
    return NULL;
}

const char *nf_ipfw_dump_result_name(nf_ipfw_dump_result result) {
    switch(result) {
    case NF_IPFW_DUMP_OK:return "OK";
    case NF_IPFW_DUMP_BAD_INPUT:return "BAD_INPUT";
    case NF_IPFW_DUMP_TRUNCATED:return "TRUNCATED";
    case NF_IPFW_DUMP_BAD_HEADER:return "BAD_HEADER";
    case NF_IPFW_DUMP_UNSUPPORTED_FLAGS:return "UNSUPPORTED_FLAGS";
    case NF_IPFW_DUMP_BAD_TLV:return "BAD_TLV";
    case NF_IPFW_DUMP_BAD_RULE:return "BAD_RULE";
    case NF_IPFW_DUMP_TOO_MANY_RULES:return "TOO_MANY_RULES";
    case NF_IPFW_DUMP_CAPACITY:return "CAPACITY";
    default:return "UNKNOWN";
    }
}
