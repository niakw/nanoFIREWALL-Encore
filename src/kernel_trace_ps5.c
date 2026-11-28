#include "kernel_trace_ps5.h"
#include "runtime_log.h"
#include <sys/sysctl.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#define CAP (1024u*1024u)
static char *previous,*current;
static size_t old_len;
static uint64_t next_poll;
static int readbuf(char *p,size_t *n){
    *n=CAP;
    if(sysctlbyname("kern.msgbuf",p,n,NULL,0)||!*n||*n>CAP)return -1;
    if(p[*n-1]!=0)return -1;
    --*n;return 0;
}
static size_t complete(const char *p,size_t n){while(n&&p[n-1]!='\n')--n;return n;}
void nf_kernel_trace_stop(void){free(previous);free(current);previous=current=NULL;old_len=0;next_poll=0;}
int nf_kernel_trace_start(void){
    previous=malloc(CAP);current=malloc(CAP);
    if(!previous||!current||readbuf(previous,&old_len)){
        nf_log_printf("[nanofirewall] native-log msgbuf unavailable errno=%d\n",errno);
        nf_kernel_trace_stop();return -1;
    }
    old_len=complete(previous,old_len);return 0;
}
static unsigned emit(const nf_ipfw_table_plan *t,const char *line,size_t n){
    if(n>=512)return 0;
    char tmp[512];memcpy(tmp,line,n);tmp[n]=0;
    const char *p=tmp;
    if(*p=='<'){const char *end=strchr(p,'>');if(!end)return 0;p=end+1;}
    unsigned number=0;char action[16];int offset=0;
    if(sscanf(p,"ipfw: %u %15s %n",&number,action,&offset)!=2||!offset||number>65535)return 0;
    nf_action expected=0;
    if(t->count&&(number==t->lookup_number||number==(unsigned)t->lookup_number+1u))expected=t->action;
    else {const nf_ipfw_plan_rule *r=nf_ipfw_plan_find_number(&t->fixed,(uint16_t)number);
        if(r&&r->op_count&&r->ops[r->op_count-1].opcode==NF_IPFW_OP_ACTION)expected=r->ops[r->op_count-1].value.action;}
    if(!expected||strcmp(action,expected==NF_ACTION_DENY?"Deny":"Accept"))return 0;
    for(char *c=tmp;*c;++c)if((unsigned char)*c<32u||(unsigned char)*c>126u)*c='?';
    nf_reject_log_printf("%s rule=%u %s host=UNKNOWN source=IPFW_KERNEL",expected==NF_ACTION_DENY?"BLOCK":"ALLOW",number,p+offset);
    return expected==NF_ACTION_DENY?NF_KERNEL_EVIDENCE_BLOCK:NF_KERNEL_EVIDENCE_ALLOW;
}
unsigned nf_kernel_trace_poll(const nf_ipfw_table_plan *t,uint64_t now){
    if(!previous||now<next_poll)return 0;
    unsigned evidence=0;
    next_poll=now+2000u;size_t n=0;
    if(readbuf(current,&n)){nf_reject_log_printf("NATIVE_LOG_UNAVAILABLE errno=%d",errno);nf_kernel_trace_stop();return 0;}
    n=complete(current,n);size_t start=0;
    if(old_len<=n&&!memcmp(previous,current,old_len))start=old_len;
    else if(old_len){
        size_t anchor=old_len<256u?old_len:256u,matches=0;
        for(size_t i=0;i+anchor<=n;++i)
            if(current[i]==previous[old_len-anchor]&&!memcmp(current+i,previous+old_len-anchor,anchor)){start=i+anchor;++matches;}
        if(matches!=1){nf_reject_log_printf("NATIVE_LOG_GAP ring advanced or ambiguous; rebasing without claiming missing verdicts");start=n;}
    }
    for(size_t pos=start;pos<n;){
        const char *end=memchr(current+pos,'\n',n-pos);if(!end)break;
        evidence|=emit(t,current+pos,(size_t)(end-current-pos));pos=(size_t)(end-current)+1;
    }
    char *swap=previous;previous=current;current=swap;old_len=n;return evidence;
}
