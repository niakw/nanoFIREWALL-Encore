#include "ipfw_table_wire_ps5.h"
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <string.h>
#include <stddef.h>
#include <stdlib.h>

static int init(void *buf,size_t cap,size_t n,size_t *used,uint8_t set) {
    if(used)*used=0;
    if(!buf||!used||set>=RESVD_SET||cap<n||((uintptr_t)buf%8u))return -1;
    memset(buf,0,n);*used=n;return 0;
}
static void name_tlv(ipfw_obj_ntlv *n,uint8_t set) {
    n->head.type=IPFW_TLV_TBL_NAME;n->head.length=sizeof(*n);
    n->idx=1;n->set=set;
    memcpy(n->name,NF_IPFW_TABLE_NAME,sizeof(NF_IPFW_TABLE_NAME));
}
static void obj(ipfw_obj_header *h,uint16_t op,uint8_t version,uint8_t set) {
    h->opheader.opcode=op;h->opheader.version=version;h->idx=1;
    name_tlv(&h->ntlv,set);
}
int nf_ipfw_table_create_wire(uint8_t set,void *buf,size_t cap,size_t *used) {
    size_t n=sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info);
    if(init(buf,cap,n,used,set))return -1;
    ipfw_obj_header *h=buf;obj(h,IP_FW_TABLE_XCREATE,0,set);
    ipfw_xtable_info *i=(void *)(h+1);
    i->type=IPFW_TABLE_ADDR;i->vmask=IPFW_VTYPE_LEGACY;
    memcpy(i->algoname,"addr:radix",sizeof("addr:radix"));
    return 0;
}
int nf_ipfw_table_add_wire(uint8_t set,const nf_cidr *entries,size_t count,void *buf,size_t cap,size_t *used) {
    if(used)*used=0;
    if(!entries||!count||count>NF_IPFW_TABLE_BATCH_MAX)return -1;
    for(size_t j=0;j<count;++j)if(!nf_ipfw_table_cidr_valid(&entries[j]))return -1;
    size_t n=sizeof(ipfw_obj_header)+sizeof(ipfw_obj_ctlv)+count*sizeof(ipfw_obj_tentry);
    if(init(buf,cap,n,used,set))return -1;
    ipfw_obj_header *h=buf;obj(h,IP_FW_TABLE_XADD,1,set);
    /* manage_table_ent_v1 passes ntlv.type to find_ref_table, which
     * compares it to the actual table subtype. Zero is not IPFW_TABLE_ADDR. */
    h->ntlv.type=IPFW_TABLE_ADDR;
    ipfw_obj_ctlv *c=(void *)(h+1);
    c->head.length=(uint32_t)(n-sizeof(*h));c->count=(uint32_t)count;c->flags=IPFW_CTF_ATOMIC;
    ipfw_obj_tentry *e=(void *)(c+1);
    for(size_t j=0;j<count;++j){
        e[j].head.length=sizeof(*e);e[j].idx=1;
        e[j].subtype=entries[j].family==NF_RULE_AF_IPV4?AF_INET:AF_INET6;
        e[j].masklen=entries[j].prefix_length;
        memcpy(&e[j].k,entries[j].address,entries[j].family==NF_RULE_AF_IPV4?4u:16u);
    }
    return 0;
}
int nf_ipfw_table_add_reply_ok(uint8_t set,const nf_cidr *entries,size_t count,const void *buf,size_t size) {
    if(!buf||!entries||!count||count>NF_IPFW_TABLE_BATCH_MAX||set>=RESVD_SET||((uintptr_t)buf%8u))return 0;
    size_t n=sizeof(ipfw_obj_header)+sizeof(ipfw_obj_ctlv)+count*sizeof(ipfw_obj_tentry);
    if(size!=n)return 0;
    const ipfw_obj_header *h=buf;
    if(h->opheader.opcode!=IP_FW_TABLE_XADD||h->opheader.version!=1||
       h->idx!=1||h->ntlv.set!=set||h->ntlv.idx!=1||h->ntlv.type!=IPFW_TABLE_ADDR||
       h->ntlv.head.type!=IPFW_TLV_TBL_NAME||h->ntlv.head.length!=sizeof(h->ntlv)||
       memcmp(h->ntlv.name,NF_IPFW_TABLE_NAME,sizeof(NF_IPFW_TABLE_NAME)))return 0;
    const ipfw_obj_ctlv *c=(const void *)(h+1);
    if(c->head.length!=n-sizeof(*h)||c->count!=count||c->flags!=IPFW_CTF_ATOMIC)return 0;
    const ipfw_obj_tentry *e=(const void *)(c+1);
    for(size_t j=0;j<count;++j){
        if(!nf_ipfw_table_cidr_valid(&entries[j])||e[j].head.length!=sizeof(*e)||e[j].idx!=1||
           e[j].result!=IPFW_TR_ADDED||e[j].masklen!=entries[j].prefix_length||
           e[j].subtype!=(entries[j].family==NF_RULE_AF_IPV4?AF_INET:AF_INET6)||
           memcmp(&e[j].k,entries[j].address,entries[j].family==NF_RULE_AF_IPV4?4u:16u))return 0;
    }
    return 1;
}
int nf_ipfw_table_list_wire(uint8_t set,void *buf,size_t cap,size_t *used) {
    if(init(buf,cap,cap,used,set)||cap<sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info)){
        if(used)*used=0;
        return -1;
    }
    obj(buf,IP_FW_TABLE_XLIST,1,set);return 0;
}
int nf_ipfw_table_find_wire(uint8_t set,const nf_cidr *entry,void *buf,size_t cap,size_t *used) {
    size_t n=sizeof(ipfw_obj_header)+sizeof(ipfw_obj_tentry);
    if(!entry||!nf_ipfw_table_cidr_valid(entry)||init(buf,cap,n,used,set))return -1;
    /* FreeBSD releng/11.4 registers XFIND at version 0 only, unlike XADD/XLIST. */
    ipfw_obj_header *h=buf;obj(h,IP_FW_TABLE_XFIND,0,set);
    h->ntlv.type=IPFW_TABLE_ADDR;
    ipfw_obj_tentry *e=(void *)(h+1);
    e->head.length=sizeof(*e);e->idx=1;
    e->subtype=entry->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6;
    e->masklen=entry->prefix_length;
    memcpy(&e->k,entry->address,entry->family==NF_RULE_AF_IPV4?4u:16u);
    return 0;
}
int nf_ipfw_table_find_reply_ok(uint8_t set,const nf_cidr *entry,const void *buf,size_t size) {
    if(!entry||!nf_ipfw_table_cidr_valid(entry)||!buf||set>=RESVD_SET||
       ((uintptr_t)buf%8u)||size!=sizeof(ipfw_obj_header)+sizeof(ipfw_obj_tentry))return 0;
    const ipfw_obj_header *h=buf;
    const ipfw_obj_tentry *e=(const void *)(h+1);
    if(h->opheader.opcode!=IP_FW_TABLE_XFIND||h->opheader.version!=0||
       h->idx!=1||h->ntlv.set!=set||h->ntlv.idx!=1||
       h->ntlv.type!=IPFW_TABLE_ADDR||h->ntlv.head.type!=IPFW_TLV_TBL_NAME||
       h->ntlv.head.length!=sizeof(h->ntlv)||
       memcmp(h->ntlv.name,NF_IPFW_TABLE_NAME,sizeof(NF_IPFW_TABLE_NAME))||
       e->head.length!=sizeof(*e)||e->idx!=1||
       e->subtype!=(entry->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6)||
       e->masklen!=entry->prefix_length||
       memcmp(&e->k,entry->address,entry->family==NF_RULE_AF_IPV4?4u:16u))return 0;
    return 1;
}
int nf_ipfw_table_destroy_wire(uint8_t set,void *buf,size_t cap,size_t *used) {
    if(init(buf,cap,sizeof(ipfw_obj_header),used,set))return -1;
    obj(buf,IP_FW_TABLE_XDESTROY,0,set);return 0;
}
int nf_ipfw_table_lookup_direction_wire_log(uint8_t set,uint16_t number,nf_action action,nf_direction direction,uint32_t quota,void *buf,size_t cap,size_t *used) {
    if(used)*used=0;
    if(number<NF_IPFW_DYNAMIC_BASE||number>NF_IPFW_DYNAMIC_END||
       (action!=NF_ACTION_DENY&&action!=NF_ACTION_ALLOW)||
       (direction!=NF_DIR_IN&&direction!=NF_DIR_OUT))return -1;
    size_t words=3u+(quota?F_INSN_SIZE(ipfw_insn_log):0u);
    size_t raw=offsetof(struct ip_fw_rule,cmd)+words*sizeof(ipfw_insn);
    size_t aligned=(raw+7u)&~(size_t)7u;
    size_t names=sizeof(ipfw_obj_ctlv)+sizeof(ipfw_obj_ntlv);
    size_t n=sizeof(ip_fw3_opheader)+names+sizeof(ipfw_obj_ctlv)+aligned;
    if(init(buf,cap,n,used,set))return -1;
    ip_fw3_opheader *h=buf;h->opcode=IP_FW_XADD;
    ipfw_obj_ctlv *c=(void *)(h+1);
    c->head.type=IPFW_TLV_TBLNAME_LIST;c->head.length=(uint32_t)names;c->count=1;c->objsize=sizeof(ipfw_obj_ntlv);
    ipfw_obj_ntlv *name=(void *)(c+1);name_tlv(name,set);
    ipfw_obj_ctlv *r=(void *)(name+1);
    r->head.type=IPFW_TLV_RULE_LIST;r->head.length=(uint32_t)(sizeof(*r)+aligned);r->count=1;
    struct ip_fw_rule *rule=(void *)(r+1);
    rule->rulenum=number;rule->set=set;rule->act_ofs=2;rule->cmd_len=(uint16_t)words;
    ipfw_insn *cmd=rule->cmd;
    /* Do not depend on O_IN/F_NOT on PS5. The 13.60 packet probe showed
     * locally-originated traffic can reach the default rule without matching
     * the expected outbound predicate. Preserve remote-endpoint semantics
     * instead: destination must not be local for the destination lookup, and
     * source must not be local for the source lookup. FreeBSD 11.4's ME
     * predicates cover IPv4 and IPv6 local addresses. */
    cmd[0].opcode=direction==NF_DIR_OUT?O_IP_DST_ME:O_IP_SRC_ME;
    cmd[0].len=(1|F_NOT);
    cmd[1].opcode=direction==NF_DIR_OUT?O_IP_DST_LOOKUP:O_IP_SRC_LOOKUP;
    cmd[1].len=1;cmd[1].arg1=1;
    size_t terminal=2;
    if(quota){
        ipfw_insn_log *log=(void *)(cmd+terminal);
        log->o.opcode=O_LOG;log->o.len=F_INSN_SIZE(ipfw_insn_log);log->max_log=quota;log->log_left=quota;
        terminal+=F_INSN_SIZE(ipfw_insn_log);
    }
    cmd[terminal].opcode=action==NF_ACTION_DENY?O_DENY:O_ACCEPT;cmd[terminal].len=1;
    return 0;
}

int nf_ipfw_table_lookup_direction_wire(uint8_t set,uint16_t number,nf_action action,nf_direction direction,void *buf,size_t cap,size_t *used){
    return nf_ipfw_table_lookup_direction_wire_log(set,number,action,direction,0,buf,cap,used);
}
int nf_ipfw_table_lookup_wire(uint8_t set,uint16_t number,nf_action action,void *buf,size_t cap,size_t *used) {
    return nf_ipfw_table_lookup_direction_wire(set,number,action,NF_DIR_OUT,buf,cap,used);
}

/* Verify the complete XLIST v1 reply. Order is unspecified. Reject extra,
 * missing, duplicate or differently masked keys, and unexpected table metadata.
 * This verifier deliberately does not equate a kernel index to the user index. */
int nf_ipfw_table_list_reply_ok(uint8_t set,const nf_cidr *entries,size_t count,
    const void *buf,size_t size,uint32_t *kernel_index) {
    if(!buf||(!entries&&count)||!kernel_index||set>=RESVD_SET||
       ((uintptr_t)buf%8u)||count>NF_CIDR_TABLE_MAX_ENTRIES)return 0;
    size_t head=sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info);
    if(size!=head+count*sizeof(ipfw_obj_tentry))return 0;
    const ipfw_obj_header *h=buf;
    const ipfw_xtable_info *i=(const void *)(h+1);
    if(h->opheader.opcode!=IP_FW_TABLE_XLIST||h->opheader.version!=1||
       i->type!=IPFW_TABLE_ADDR||i->set!=set||i->count!=count||i->size!=size||
       i->vmask!=IPFW_VTYPE_LEGACY||
       memcmp(i->tablename,NF_IPFW_TABLE_NAME,sizeof(NF_IPFW_TABLE_NAME))||
       memcmp(i->algoname,"addr:radix",sizeof("addr:radix")))return 0;
    uint8_t *seen=count?calloc(count,1u):NULL;
    if(count&&!seen)return 0;
    const ipfw_obj_tentry *e=(const void *)(i+1);
    int ok=0;
    for(size_t j=0;j<count;++j){
        if(e[j].head.length!=sizeof(*e))goto done;
        nf_cidr c={0};
        if(e[j].subtype==AF_INET)c.family=NF_RULE_AF_IPV4;
        else if(e[j].subtype==AF_INET6)c.family=NF_RULE_AF_IPV6;
        else goto done;
        c.prefix_length=e[j].masklen;
        memcpy(c.address,&e[j].k,c.family==NF_RULE_AF_IPV4?4u:16u);
        if(!nf_ipfw_table_cidr_valid(&c))goto done;
        size_t lo=0,hi=count;
        while(lo<hi){
            size_t mid=lo+(hi-lo)/2u;
            const nf_cidr *p=&entries[mid];
            int cmp=p->family!=c.family?(p->family<c.family?-1:1):memcmp(p->address,c.address,16);
            if(!cmp)cmp=(p->prefix_length>c.prefix_length)-(p->prefix_length<c.prefix_length);
            if(cmp<0)lo=mid+1u;else hi=mid;
        }
        if(lo==count||seen[lo]||entries[lo].family!=c.family||
           entries[lo].prefix_length!=c.prefix_length||memcmp(entries[lo].address,c.address,16))goto done;
        seen[lo]=1;
    }
    *kernel_index=i->kidx;ok=1;
done:
    free(seen);return ok;
}
