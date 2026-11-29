#include "../src/ipfw_table_wire_ps5.h"
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <assert.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
int main(void){
    _Alignas(8) unsigned char buf[65536];
    nf_cidr entries[2]={{.family=NF_RULE_AF_IPV4,.address={8,8,8,0},.prefix_length=24},
                         {.family=NF_RULE_AF_IPV6,.address={0x26,6,0x47,0},.prefix_length=32}};
    size_t n=0;
    assert(!nf_ipfw_table_create_wire(29,buf,sizeof(buf),&n));
    ipfw_obj_header *h=(void *)buf;
    ipfw_xtable_info *info=(void *)(h+1);
    assert(h->opheader.opcode==IP_FW_TABLE_XCREATE&&info->type==IPFW_TABLE_ADDR);
    assert(!strcmp(info->algoname,"addr:radix"));
    assert(!nf_ipfw_table_add_wire(29,entries,2,buf,sizeof(buf),&n));
    ipfw_obj_ctlv *c=(void *)(h+1);
    ipfw_obj_tentry *e=(void *)(c+1);
    assert(h->opheader.opcode==IP_FW_TABLE_XADD&&h->opheader.version==1);
    assert(c->count==2&&c->flags==IPFW_CTF_ATOMIC&&h->ntlv.type==IPFW_TABLE_ADDR);
    assert(e[0].subtype==AF_INET&&e[1].subtype==AF_INET6&&e[0].masklen==24);
    assert(!nf_ipfw_table_add_reply_ok(29,entries,2,buf,n));
    e[0].result=e[1].result=IPFW_TR_ADDED;
    assert(nf_ipfw_table_add_reply_ok(29,entries,2,buf,n));
    e[1].result=IPFW_TR_ERROR;assert(!nf_ipfw_table_add_reply_ok(29,entries,2,buf,n));
    assert(!nf_ipfw_table_add_reply_ok(29,entries,2,buf,n-1));
    assert(nf_ipfw_table_add_wire(29,entries,0,buf,sizeof(buf),&n)!=0);
    assert(nf_ipfw_table_add_wire(29,entries,2,buf,16,&n)!=0);
    size_t list_size=sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info)+2*sizeof(ipfw_obj_tentry);
    assert(!nf_ipfw_table_list_wire(29,buf,list_size,&n));
    info=(void *)(h+1);
    info->type=IPFW_TABLE_ADDR;info->set=29;info->count=2;info->size=(uint32_t)n;
    info->vmask=IPFW_VTYPE_LEGACY;info->kidx=17;
    memcpy(info->tablename,NF_IPFW_TABLE_NAME,sizeof(NF_IPFW_TABLE_NAME));
    memcpy(info->algoname,"addr:radix",sizeof("addr:radix"));
    e=(void *)(info+1);
    for(size_t j=0;j<2;++j){
        e[j].head.length=sizeof(*e);e[j].subtype=j?AF_INET:AF_INET6;
        e[j].masklen=entries[1-j].prefix_length;
        memcpy(&e[j].k,entries[1-j].address,j?4:16);
    }
    uint32_t idx=0;
    assert(nf_ipfw_table_list_reply_ok(29,entries,2,buf,n,&idx)&&idx==17);
    e[1]=e[0];assert(!nf_ipfw_table_list_reply_ok(29,entries,2,buf,n,&idx));
    assert(!nf_ipfw_table_list_reply_ok(29,entries,2,buf,n-1,&idx));
    nf_cidr find4={.family=NF_RULE_AF_IPV4,.address={54,215,187,13},.prefix_length=32};
    assert(!nf_ipfw_table_find_wire(0,&find4,buf,sizeof(buf),&n));
    h=(void *)buf;e=(void *)(h+1);
    assert(h->opheader.opcode==IP_FW_TABLE_XFIND&&h->opheader.version==0);
    assert(h->ntlv.type==IPFW_TABLE_ADDR&&h->ntlv.set==0);
    assert(e->subtype==AF_INET&&e->masklen==32&&!memcmp(&e->k,find4.address,4));
    assert(nf_ipfw_table_find_reply_ok(0,&find4,buf,n));
    h->opheader.version=1;assert(!nf_ipfw_table_find_reply_ok(0,&find4,buf,n));
    h->opheader.version=0;
    e->masklen=31;assert(!nf_ipfw_table_find_reply_ok(0,&find4,buf,n));
    assert(!nf_ipfw_table_find_wire(0,&entries[1],buf,sizeof(buf),&n));
    e=(void *)((ipfw_obj_header *)buf+1);
    assert(e->subtype==AF_INET6&&nf_ipfw_table_find_reply_ok(0,&entries[1],buf,n));
    assert(!nf_ipfw_table_lookup_wire(29,51000,NF_ACTION_DENY,buf,sizeof(buf),&n));
    ip_fw3_opheader *op=(void *)buf; c=(void *)(op+1);
    ipfw_obj_ntlv *name=(void *)(c+1);
    ipfw_obj_ctlv *r=(void *)(name+1);
    struct ip_fw_rule *rule=(void *)(r+1);
    assert(op->opcode==IP_FW_XADD&&c->head.type==IPFW_TLV_TBLNAME_LIST);
    assert(r->count==1&&rule->cmd_len==3&&rule->act_ofs==2);
    assert(rule->cmd[1].opcode==O_IP_DST_LOOKUP&&rule->cmd[1].arg1==name->idx);
    assert(rule->cmd[2].opcode==O_DENY);
    assert(rule->cmd[0].opcode==O_IP_DST_ME&&rule->cmd[0].len==(1|F_NOT));
    assert(!nf_ipfw_table_lookup_direction_wire_log(29,51000,NF_ACTION_DENY,NF_DIR_OUT,64,buf,sizeof(buf),&n));
    assert(rule->act_ofs==2&&rule->cmd_len==3+F_INSN_SIZE(ipfw_insn_log));
    ipfw_insn_log *lg=(void *)(rule->cmd+2);
    assert(lg->o.opcode==O_LOG&&lg->max_log==64&&lg->log_left==64);
    assert(rule->cmd[rule->cmd_len-1].opcode==O_DENY);
    for(unsigned a=NF_ACTION_ALLOW;a<=NF_ACTION_DENY;++a){
        assert(!nf_ipfw_table_lookup_direction_wire(29,51001,(nf_action)a,NF_DIR_IN,buf,sizeof(buf),&n));
        assert(rule->cmd_len==3&&rule->act_ofs==2);
        assert(rule->cmd[0].opcode==O_IP_SRC_ME&&rule->cmd[0].len==(1|F_NOT));
        assert(rule->cmd[1].opcode==O_IP_SRC_LOOKUP&&rule->cmd[1].arg1==name->idx);
        assert(rule->cmd[2].opcode==(a==NF_ACTION_DENY?O_DENY:O_ACCEPT));
    }
    assert(nf_ipfw_table_lookup_direction_wire(29,51001,NF_ACTION_DENY,(nf_direction)0,buf,sizeof(buf),&n)!=0);
    const size_t big_count=NF_RULE_MAX_ENTRIES+1u;
    nf_cidr *big_entries=calloc(big_count,sizeof(*big_entries));assert(big_entries);
    for(size_t j=0;j<big_count;++j){
        big_entries[j].family=NF_RULE_AF_IPV4;big_entries[j].prefix_length=32;
        big_entries[j].address[0]=11;
        big_entries[j].address[1]=(uint8_t)(j>>16);
        big_entries[j].address[2]=(uint8_t)(j>>8);
        big_entries[j].address[3]=(uint8_t)j;
    }
    size_t big_size=sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info)+big_count*sizeof(ipfw_obj_tentry);
    unsigned char *big=calloc(1,big_size);assert(big);
    size_t big_n=0;assert(!nf_ipfw_table_list_wire(29,big,big_size,&big_n)&&big_n==big_size);
    ipfw_obj_header *bh=(void *)big;ipfw_xtable_info *bi=(void *)(bh+1);
    bi->type=IPFW_TABLE_ADDR;bi->set=29;bi->count=(uint32_t)big_count;bi->size=(uint32_t)big_n;
    bi->vmask=IPFW_VTYPE_LEGACY;bi->kidx=31;
    memcpy(bi->tablename,NF_IPFW_TABLE_NAME,sizeof(NF_IPFW_TABLE_NAME));
    memcpy(bi->algoname,"addr:radix",sizeof("addr:radix"));
    ipfw_obj_tentry *be=(void *)(bi+1);
    for(size_t j=0;j<big_count;++j){
        be[j].head.length=sizeof(*be);be[j].subtype=AF_INET;be[j].masklen=32;
        memcpy(&be[j].k,big_entries[j].address,4);
    }
    idx=0;assert(nf_ipfw_table_list_reply_ok(29,big_entries,big_count,big,big_n,&idx)&&idx==31);
    free(big);free(big_entries);
    return 0;
}
