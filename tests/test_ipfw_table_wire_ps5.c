#include "../src/ipfw_table_wire_ps5.h"
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <assert.h>
#include <stddef.h>
#include <string.h>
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
    assert(!nf_ipfw_table_lookup_wire(29,51000,NF_ACTION_DENY,buf,sizeof(buf),&n));
    ip_fw3_opheader *op=(void *)buf; c=(void *)(op+1);
    ipfw_obj_ntlv *name=(void *)(c+1);
    ipfw_obj_ctlv *r=(void *)(name+1);
    struct ip_fw_rule *rule=(void *)(r+1);
    assert(op->opcode==IP_FW_XADD&&c->head.type==IPFW_TLV_TBLNAME_LIST);
    assert(r->count==1&&rule->cmd_len==3&&rule->act_ofs==2);
    assert(rule->cmd[1].opcode==O_IP_DST_LOOKUP&&rule->cmd[1].arg1==name->idx);
    assert(rule->cmd[2].opcode==O_DENY);
    return 0;
}
