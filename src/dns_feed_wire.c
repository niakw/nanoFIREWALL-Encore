#include "dns_feed_wire.h"

#include <ctype.h>
#include <string.h>

enum {
    O_MAGIC=0,
    O_VERSION=4,
    O_SIZE=6,
    O_SEQUENCE=8,
    O_DOMAIN_LENGTH=16,
    O_RESERVED16=18,
    O_DOMAIN=20,
    O_RESERVED_TAIL=274,
    O_CHECKSUM=276
};

static const uint8_t MAGIC[4]={'N','F','D','1'};

static void put16(uint8_t *p,uint16_t v) {
    p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);
}
static void put32(uint8_t *p,uint32_t v) {
    for(unsigned i=0;i<4;++i)p[i]=(uint8_t)(v>>(8u*i));
}
static void put64(uint8_t *p,uint64_t v) {
    for(unsigned i=0;i<8;++i)p[i]=(uint8_t)(v>>(8u*i));
}
static uint16_t get16(const uint8_t *p) {
    return (uint16_t)p[0]|((uint16_t)p[1]<<8);
}
static uint32_t get32(const uint8_t *p) {
    uint32_t v=0;for(unsigned i=0;i<4;++i)v|=(uint32_t)p[i]<<(8u*i);return v;
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v=0;for(unsigned i=0;i<8;++i)v|=(uint64_t)p[i]<<(8u*i);return v;
}
static uint32_t crc32_bytes(const uint8_t *data,size_t length) {
    uint32_t crc=0xffffffffu;
    for(size_t i=0;i<length;++i) {
        crc^=data[i];
        for(unsigned bit=0;bit<8;++bit)
            crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);
    }
    return ~crc;
}
static int normalize_hostname(const char *input,
                              char out[NF_DOMAIN_PATTERN_MAX+1u]) {
    if(!input||!out)return 0;
    size_t n=strlen(input);
    while(n&&input[n-1u]=='.')--n;
    if(n==0||n>NF_DOMAIN_PATTERN_MAX)return 0;
    for(size_t i=0;i<n;++i) {
        unsigned char ch=(unsigned char)input[i];
        if(isalnum(ch))out[i]=(char)tolower(ch);
        else if(ch=='.'||ch=='-'||ch=='_')out[i]=(char)ch;
        else return 0;
    }
    out[n]='\0';
    return out[0]!='.'&&out[n-1u]!='.';
}

nf_dns_feed_result nf_dns_feed_encode(
    const nf_dns_feed_record *record,
    uint8_t wire[NF_DNS_FEED_WIRE_SIZE]) {
    if(!record||!wire)return NF_DNS_FEED_BAD_SIZE;
    if(record->sequence==0)return NF_DNS_FEED_BAD_SEQUENCE;

    char normalized[NF_DOMAIN_PATTERN_MAX+1u];
    if(!normalize_hostname(record->hostname,normalized))
        return NF_DNS_FEED_BAD_HOSTNAME;
    size_t n=strlen(normalized);

    memset(wire,0,NF_DNS_FEED_WIRE_SIZE);
    memcpy(wire+O_MAGIC,MAGIC,sizeof(MAGIC));
    put16(wire+O_VERSION,NF_DNS_FEED_SCHEMA);
    put16(wire+O_SIZE,NF_DNS_FEED_WIRE_SIZE);
    put64(wire+O_SEQUENCE,record->sequence);
    put16(wire+O_DOMAIN_LENGTH,(uint16_t)n);
    memcpy(wire+O_DOMAIN,normalized,n);
    put32(wire+O_CHECKSUM,crc32_bytes(wire,O_CHECKSUM));
    return NF_DNS_FEED_OK;
}

nf_dns_feed_result nf_dns_feed_decode(
    const uint8_t *wire,
    size_t length,
    uint64_t previous_sequence,
    nf_dns_feed_record *record) {
    if(!wire||!record||length!=NF_DNS_FEED_WIRE_SIZE)
        return NF_DNS_FEED_BAD_SIZE;
    if(memcmp(wire+O_MAGIC,MAGIC,sizeof(MAGIC))!=0)
        return NF_DNS_FEED_BAD_MAGIC;
    if(get16(wire+O_VERSION)!=NF_DNS_FEED_SCHEMA||
       get16(wire+O_SIZE)!=NF_DNS_FEED_WIRE_SIZE)
        return NF_DNS_FEED_BAD_VERSION;
    if(get16(wire+O_RESERVED16)!=0||
       wire[O_RESERVED_TAIL]!=0||
       wire[O_RESERVED_TAIL+1]!=0)
        return NF_DNS_FEED_BAD_RESERVED;
    if(get32(wire+O_CHECKSUM)!=crc32_bytes(wire,O_CHECKSUM))
        return NF_DNS_FEED_BAD_CHECKSUM;

    uint64_t sequence=get64(wire+O_SEQUENCE);
    if(sequence==0)return NF_DNS_FEED_BAD_SEQUENCE;
    if(sequence<=previous_sequence)return NF_DNS_FEED_REPLAY;

    uint16_t n=get16(wire+O_DOMAIN_LENGTH);
    if(n==0||n>NF_DOMAIN_PATTERN_MAX)
        return NF_DNS_FEED_BAD_HOSTNAME;
    for(size_t i=n;i<NF_DOMAIN_PATTERN_MAX+1u;++i)
        if(wire[O_DOMAIN+i]!=0)
            return NF_DNS_FEED_BAD_RESERVED;

    char hostname[NF_DOMAIN_PATTERN_MAX+1u];
    memcpy(hostname,wire+O_DOMAIN,n);
    hostname[n]='\0';
    char normalized[NF_DOMAIN_PATTERN_MAX+1u];
    if(!normalize_hostname(hostname,normalized)||
       strcmp(hostname,normalized)!=0)
        return NF_DNS_FEED_BAD_HOSTNAME;

    memset(record,0,sizeof(*record));
    record->sequence=sequence;
    memcpy(record->hostname,hostname,n+1u);
    return NF_DNS_FEED_OK;
}

const char *nf_dns_feed_result_name(nf_dns_feed_result result) {
    switch(result) {
    case NF_DNS_FEED_OK:return "OK";
    case NF_DNS_FEED_BAD_SIZE:return "BAD_SIZE";
    case NF_DNS_FEED_BAD_MAGIC:return "BAD_MAGIC";
    case NF_DNS_FEED_BAD_VERSION:return "BAD_VERSION";
    case NF_DNS_FEED_BAD_RESERVED:return "BAD_RESERVED";
    case NF_DNS_FEED_BAD_CHECKSUM:return "BAD_CHECKSUM";
    case NF_DNS_FEED_BAD_SEQUENCE:return "BAD_SEQUENCE";
    case NF_DNS_FEED_REPLAY:return "REPLAY";
    case NF_DNS_FEED_BAD_HOSTNAME:return "BAD_HOSTNAME";
    default:return "UNKNOWN";
    }
}
