#include "../src/traffic_trace.h"
#include <assert.h>
#include <string.h>
int main(void){
    uint8_t packet[64]={0};packet[0]=0x45;packet[3]=40;packet[9]=6;packet[12]=192;packet[13]=168;packet[16]=203;packet[17]=0;packet[18]=113;packet[19]=9;packet[20]=0xc0;packet[21]=1;packet[22]=1;packet[23]=187;
    nf_traffic_packet p;assert(!nf_traffic_decode(packet,40,12,NF_DIR_OUT,&p));
    assert(p.flow.destination_port==443&&p.ports_known);
    nf_cidr c={.family=NF_RULE_AF_IPV4,.address={203,0,113,0},.prefix_length=24};
    nf_ipfw_plan_rule defaults={.rule_number=65000,.op_count=1};defaults.ops[0].opcode=NF_IPFW_OP_ACTION;defaults.ops[0].value.action=NF_ACTION_ALLOW;
    nf_ipfw_table_plan table={.fixed={.rules=&defaults,.count=1},.entries=&c,.count=1,.lookup_number=51000,.action=NF_ACTION_DENY};
    uint16_t r;assert(nf_traffic_expected(&table,&p,&r)==NF_ACTION_DENY&&r==51000);
    p.flow.destination[0]=198;assert(nf_traffic_expected(&table,&p,&r)==NF_ACTION_ALLOW&&r==65000);
    assert(nf_traffic_decode(packet,10,12,NF_DIR_OUT,&p)<0);
    uint8_t q[]={0,1,1,0,0,1,0,0,0,0,0,0,3,'W','W','W',7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    char name[254];uint16_t type;
    assert(!nf_traffic_dns_name(q,sizeof(q),name,sizeof(name),&type)&&!strcmp(name,"www.example.com")&&type==1);
    q[12]=0xc0;assert(nf_traffic_dns_name(q,sizeof(q),name,sizeof(name),&type)<0);
    return 0;
}
