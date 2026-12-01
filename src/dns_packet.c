#include "dns_packet.h"

#include <ctype.h>
#include <string.h>

typedef struct {
    char owner[NF_DNS_NAME_MAX + 1u];
    uint16_t type;
    uint32_t ttl;
    union {
        uint8_t address[16];
        char cname[NF_DNS_NAME_MAX + 1u];
    } data;
} answer_record;

static uint16_t read16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] << 8) | p[1];
}
static uint32_t read32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
static void write16(uint8_t *p,uint16_t value) {
    p[0]=(uint8_t)(value>>8);p[1]=(uint8_t)value;
}

static int normalize_name(const char *input,
                          char out[NF_DNS_NAME_MAX + 1u]) {
    if (!input || !out)
        return 0;
    size_t n=strlen(input);
    while (n && input[n-1u]=='.')
        --n;
    if (n==0 || n>NF_DNS_NAME_MAX)
        return 0;
    size_t label=0;
    for (size_t i=0;i<n;++i) {
        unsigned char ch=(unsigned char)input[i];
        if (ch=='.') {
            if (label==0 || label>63u)
                return 0;
            out[i]='.';
            label=0;
        } else if (isalnum(ch) || ch=='-' || ch=='_') {
            out[i]=(char)tolower(ch);
            ++label;
        } else {
            return 0;
        }
    }
    if (label==0 || label>63u)
        return 0;
    out[n]='\0';
    return 1;
}

static nf_dns_packet_result decode_name(
    const uint8_t *packet,size_t length,size_t *offset,
    char out[NF_DNS_NAME_MAX+1u]) {
    if (!packet || !offset || !out || *offset>=length)
        return NF_DNS_PACKET_MALFORMED;

    size_t pos=*offset;
    size_t outlen=0;
    size_t consumed=0;
    int jumped=0;
    unsigned jumps=0;

    while (1) {
        if (pos>=length)
            return NF_DNS_PACKET_MALFORMED;
        uint8_t len=packet[pos];
        if ((len&0xc0u)==0xc0u) {
            if (pos+1u>=length || ++jumps>32u)
                return NF_DNS_PACKET_MALFORMED;
            uint16_t ptr=(uint16_t)(((len&0x3fu)<<8)|packet[pos+1u]);
            if (ptr>=length)
                return NF_DNS_PACKET_MALFORMED;
            if (!jumped)
                consumed=(pos+2u)-*offset;
            pos=ptr;
            jumped=1;
            continue;
        }
        if ((len&0xc0u)!=0 || len>63u)
            return NF_DNS_PACKET_MALFORMED;
        ++pos;
        if (len==0) {
            if (!jumped)
                consumed=pos-*offset;
            break;
        }
        if (pos+len>length)
            return NF_DNS_PACKET_MALFORMED;
        if (outlen) {
            if (outlen+1u>NF_DNS_NAME_MAX)
                return NF_DNS_PACKET_MALFORMED;
            out[outlen++]='.';
        }
        if (outlen+len>NF_DNS_NAME_MAX)
            return NF_DNS_PACKET_MALFORMED;
        for (uint8_t i=0;i<len;++i) {
            unsigned char ch=packet[pos+i];
            if (!(isalnum(ch)||ch=='-'||ch=='_'))
                return NF_DNS_PACKET_MALFORMED;
            out[outlen++]=(char)tolower(ch);
        }
        pos+=len;
    }

    if (outlen==0)
        return NF_DNS_PACKET_MALFORMED;
    out[outlen]='\0';
    *offset+=consumed;
    return NF_DNS_PACKET_OK;
}

nf_dns_packet_result nf_dns_build_query(
    const char *hostname,uint16_t qtype,uint16_t transaction_id,
    uint8_t *packet,size_t capacity,size_t *packet_size) {
    if (packet_size)
        *packet_size=0;
    if (!hostname || !packet || !packet_size ||
        transaction_id==0 || (qtype!=1u && qtype!=28u))
        return NF_DNS_PACKET_BAD_INPUT;

    char normalized[NF_DNS_NAME_MAX+1u];
    if (!normalize_name(hostname,normalized))
        return NF_DNS_PACKET_BAD_NAME;

    if (capacity<17u)
        return NF_DNS_PACKET_TOO_SMALL;
    memset(packet,0,capacity);
    write16(packet,transaction_id);
    write16(packet+2,0x0100u);
    write16(packet+4,1u);

    size_t offset=12;
    const char *label=normalized;
    while (*label) {
        const char *dot=strchr(label,'.');
        size_t n=dot?(size_t)(dot-label):strlen(label);
        if (n==0 || n>63u || offset+1u+n+5u>capacity)
            return NF_DNS_PACKET_TOO_SMALL;
        packet[offset++]=(uint8_t)n;
        memcpy(packet+offset,label,n);
        offset+=n;
        if (!dot)
            break;
        label=dot+1;
    }
    packet[offset++]=0;
    write16(packet+offset,qtype);offset+=2;
    write16(packet+offset,1u);offset+=2;
    *packet_size=offset;
    return NF_DNS_PACKET_OK;
}

static int name_in_set(char names[][NF_DNS_NAME_MAX+1u],
                       size_t count,const char *name) {
    for(size_t i=0;i<count;++i)
        if(strcmp(names[i],name)==0)
            return 1;
    return 0;
}

static int address_duplicate(const nf_dns_resolution *r,
                             nf_rule_family family,
                             const uint8_t *address) {
    size_t bytes=family==NF_RULE_AF_IPV4?4u:16u;
    for(size_t i=0;i<r->count;++i)
        if(r->families[i]==family &&
           memcmp(r->addresses[i],address,bytes)==0)
            return 1;
    return 0;
}

nf_dns_packet_result nf_dns_parse_resolution(
    const uint8_t *packet,size_t length,const char *hostname,
    uint16_t qtype,uint16_t transaction_id,nf_dns_resolution *resolution) {
    if (!packet || !hostname || !resolution ||
        transaction_id==0 || (qtype!=1u && qtype!=28u))
        return NF_DNS_PACKET_BAD_INPUT;
    if (length<12u || length>NF_DNS_PACKET_MAX)
        return NF_DNS_PACKET_MALFORMED;

    char expected[NF_DNS_NAME_MAX+1u];
    if (!normalize_name(hostname,expected))
        return NF_DNS_PACKET_BAD_NAME;

    uint16_t id=read16(packet);
    uint16_t flags=read16(packet+2);
    uint16_t qd=read16(packet+4);
    uint16_t an=read16(packet+6);
    if (id!=transaction_id || (flags&0x8000u)==0 ||
        (flags&0x7800u)!=0 || qd!=1u)
        return NF_DNS_PACKET_UNRELATED;
    if ((flags&0x0200u)!=0)
        return NF_DNS_PACKET_MALFORMED;
    if ((flags&0x000fu)!=0)
        return NF_DNS_PACKET_RCODE;
    if (an>NF_DNS_ANSWER_MAX)
        return NF_DNS_PACKET_TOO_MANY;

    size_t offset=12;
    char question[NF_DNS_NAME_MAX+1u];
    nf_dns_packet_result nr=decode_name(packet,length,&offset,question);
    if (nr!=NF_DNS_PACKET_OK)
        return nr;
    if (offset+4u>length)
        return NF_DNS_PACKET_MALFORMED;
    uint16_t parsed_qtype=read16(packet+offset);
    uint16_t qclass=read16(packet+offset+2u);
    offset+=4u;
    if (strcmp(question,expected)!=0 ||
        parsed_qtype!=qtype || qclass!=1u)
        return NF_DNS_PACKET_UNRELATED;

    answer_record records[NF_DNS_ANSWER_MAX];
    size_t count=0;
    for(uint16_t i=0;i<an;++i) {
        answer_record record;
        memset(&record,0,sizeof(record));
        nr=decode_name(packet,length,&offset,record.owner);
        if(nr!=NF_DNS_PACKET_OK)
            return nr;
        if(offset+10u>length)
            return NF_DNS_PACKET_MALFORMED;
        record.type=read16(packet+offset);
        uint16_t klass=read16(packet+offset+2u);
        record.ttl=read32(packet+offset+4u);
        uint16_t rdlen=read16(packet+offset+8u);
        offset+=10u;
        if(offset+rdlen>length)
            return NF_DNS_PACKET_MALFORMED;
        if(klass==1u && record.type==1u && rdlen==4u) {
            memcpy(record.data.address,packet+offset,4u);
            records[count++]=record;
        } else if(klass==1u && record.type==28u && rdlen==16u) {
            memcpy(record.data.address,packet+offset,16u);
            records[count++]=record;
        } else if(klass==1u && record.type==5u) {
            size_t cname_offset=offset;
            nr=decode_name(packet,length,&cname_offset,record.data.cname);
            if(nr!=NF_DNS_PACKET_OK || cname_offset!=offset+rdlen)
                return NF_DNS_PACKET_MALFORMED;
            records[count++]=record;
        }
        offset+=rdlen;
    }

    char allowed[NF_DNS_CNAME_DEPTH_MAX+1u][NF_DNS_NAME_MAX+1u];
    size_t allowed_count=1;
    {
        size_t n = strlen(expected);
        if (n > NF_DNS_NAME_MAX)
            return NF_DNS_PACKET_MALFORMED;
        memcpy(allowed[0], expected, n);
        allowed[0][n] = '\0';
    }
    uint32_t min_ttl=UINT32_MAX;

    for(unsigned depth=0;depth<NF_DNS_CNAME_DEPTH_MAX;++depth) {
        int added=0;
        for(size_t i=0;i<count;++i) {
            if(records[i].type!=5u ||
               !name_in_set(allowed,allowed_count,records[i].owner) ||
               name_in_set(allowed,allowed_count,records[i].data.cname))
                continue;
            if(allowed_count>=NF_DNS_CNAME_DEPTH_MAX+1u)
                return NF_DNS_PACKET_TOO_MANY;
            {
                size_t n = strlen(records[i].data.cname);
                if (n > NF_DNS_NAME_MAX)
                    return NF_DNS_PACKET_MALFORMED;
                memcpy(allowed[allowed_count], records[i].data.cname, n);
                allowed[allowed_count][n] = '\0';
                ++allowed_count;
            }
            if(records[i].ttl<min_ttl)
                min_ttl=records[i].ttl;
            added=1;
        }
        if(!added)
            break;
    }

    memset(resolution,0,sizeof(*resolution));
    for(size_t i=0;i<count;++i) {
        nf_rule_family family;
        size_t bytes;
        if(records[i].type==1u && qtype==1u) {
            family=NF_RULE_AF_IPV4;bytes=4u;
        } else if(records[i].type==28u && qtype==28u) {
            family=NF_RULE_AF_IPV6;bytes=16u;
        } else {
            continue;
        }
        if(!name_in_set(allowed,allowed_count,records[i].owner))
            continue;
        if(address_duplicate(resolution,family,records[i].data.address))
            continue;
        if(resolution->count>=NF_DYNAMIC_IP_PER_DOMAIN_MAX)
            return NF_DNS_PACKET_TOO_MANY;
        resolution->families[resolution->count]=family;
        memcpy(resolution->addresses[resolution->count],
               records[i].data.address,bytes);
        ++resolution->count;
        if(records[i].ttl<min_ttl)
            min_ttl=records[i].ttl;
    }

    if(resolution->count==0)
        return NF_DNS_PACKET_NO_ADDRESS;
    resolution->ttl_seconds=min_ttl==UINT32_MAX?1u:min_ttl;
    if(resolution->ttl_seconds==0)
        resolution->ttl_seconds=1u;
    return NF_DNS_PACKET_OK;
}

const char *nf_dns_packet_result_name(nf_dns_packet_result result) {
    switch(result) {
    case NF_DNS_PACKET_OK:return "OK";
    case NF_DNS_PACKET_BAD_INPUT:return "BAD_INPUT";
    case NF_DNS_PACKET_BAD_NAME:return "BAD_NAME";
    case NF_DNS_PACKET_TOO_SMALL:return "TOO_SMALL";
    case NF_DNS_PACKET_MALFORMED:return "MALFORMED";
    case NF_DNS_PACKET_UNRELATED:return "UNRELATED";
    case NF_DNS_PACKET_RCODE:return "RCODE";
    case NF_DNS_PACKET_TOO_MANY:return "TOO_MANY";
    case NF_DNS_PACKET_NO_ADDRESS:return "NO_ADDRESS";
    default:return "UNKNOWN";
    }
}
