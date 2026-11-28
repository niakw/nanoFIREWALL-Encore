#include "database_update.h"
#include "domain_ip_database.h"
#include "third_party/sha256/sha256.h"
#include <stdlib.h>
#include <string.h>

static int hex(char c) {
    if(c>='0'&&c<='9')return c-'0';
    if(c>='a'&&c<='f')return c-'a'+10;
    return -1;
}
int nf_db_manifest_entry(const char *data,size_t size,nf_mode mode,nf_db_entry *out) {
    const size_t header=sizeof(NF_DB_MANIFEST_HEADER)-1;
    if(!data||!out||size<header||size>1024||memchr(data,0,size)||
       memcmp(data,NF_DB_MANIFEST_HEADER,header))return -1;
    int wanted=mode==NF_MODE_ALLOW_INTERNET_EXCEPT?2:mode==NF_MODE_BLOCK_INTERNET_EXCEPT?1:0;
    if(!wanted)return -1;
    unsigned seen=0;nf_db_entry selected={0};
    size_t pos=header;
    while(pos<size) {
        char row[128];size_t start=pos;
        while(pos<size&&data[pos]!='\n')++pos;
        size_t n=pos-start;if(pos==size||!n||n>=sizeof(row))return -1;
        ++pos;memcpy(row,data+start,n);row[n]=0;
        char *length=strchr(row,'\t');if(!length)return -1;*length++=0;
        char *digest=strchr(length,'\t');if(!digest)return -1;*digest++=0;
        unsigned key=!strcmp(row,"allow-ip.db")?1u:!strcmp(row,"deny-ip.db")?2u:0;
        if(!key||(seen&key)||strlen(digest)!=64||!*length)return -1;
        seen|=key;nf_db_entry candidate={0};
        for(const char *p=length;*p;++p) {
            if(*p<'0'||*p>'9'||candidate.size>NF_CONFIG_MAX_BYTES/10u)return -1;
            candidate.size=candidate.size*10u+(unsigned)(*p-'0');
        }
        if(!candidate.size||candidate.size>NF_CONFIG_MAX_BYTES)return -1;
        for(size_t i=0;i<32;++i) {
            int hi=hex(digest[i*2]),lo=hex(digest[i*2+1]);
            if(hi<0||lo<0)return -1;
            candidate.sha256[i]=(unsigned char)((hi<<4)|lo);
        }
        if(key==(unsigned)wanted)selected=candidate;
    }
    if(seen!=3)return -1;
    *out=selected;return 0;
}
int nf_db_verify(const nf_db_entry *e,const char *data,size_t size) {
    if(!e||!data||size!=e->size||size>NF_CONFIG_MAX_BYTES)return 0;
    SHA256_CTX ctx;unsigned char digest[32];
    sha256_init(&ctx);sha256_update(&ctx,(const unsigned char *)data,size);sha256_final(&ctx,digest);
    return memcmp(digest,e->sha256,32)==0;
}
int nf_db_fetch_update(nf_mode mode,const char *local,size_t local_size,nf_db_fetch_fn fetch,
                       void *ctx,char **out,size_t *size) {
    if(!local||!fetch||!out||!size)return -1;
    *out=NULL;*size=0;
    char manifest[1024];size_t count=0;
    if(fetch(ctx,"domain-ip-manifest.tsv",manifest,sizeof(manifest),&count)!=0)return -1;
    nf_db_entry entry;
    if(count>sizeof(manifest)||nf_db_manifest_entry(manifest,count,mode,&entry)!=0)return -1;
    if(nf_db_verify(&entry,local,local_size))return 0;
    char *data=malloc(entry.size);if(!data)return -1;
    const char *name=mode==NF_MODE_ALLOW_INTERNET_EXCEPT?"deny-ip.db":"allow-ip.db";
    count=0;
    if(fetch(ctx,name,data,entry.size,&count)!=0||!nf_db_verify(&entry,data,count)) {
        free(data);return -1;
    }
    *out=data;*size=count;return 1;
}
nf_packet_runtime_result nf_db_replace_active(nf_packet_runtime *runtime,nf_firewall_policy *p,
        const char *data,size_t size,uint64_t now,nf_db_save_fn save,void *ctx) {
    if(!runtime||!p||runtime->policy!=p||!p->domain_database_loaded||!save||
       runtime->tx_session.state!=NF_IPFW_TX_VERIFIED||!runtime->tx_session.generation||
       runtime->tx_session.recovery_compromised)
        return NF_PACKET_RUNTIME_REQUIREMENTS_FAILED;
    nf_firewall_policy candidate=*p;
    nf_rule_set_init(&candidate.filters,p->filters.default_in,p->filters.default_out);
    nf_domain_list_init(&candidate.base_dns_names);
    if(nf_domain_ip_apply(&candidate,data,size)!=0) {
        nf_rule_set_free(&candidate.filters);nf_domain_list_free(&candidate.base_dns_names);
        return NF_PACKET_RUNTIME_MATERIALIZE_FAILED;
    }
    nf_rule_set old=p->filters;nf_domain_list old_names=p->base_dns_names;
    p->filters=candidate.filters;p->base_dns_names=candidate.base_dns_names;
    nf_packet_runtime_result result=nf_packet_runtime_tick(runtime,now);
    if(result==NF_PACKET_RUNTIME_OK && save(ctx,data,size)==0) {
        nf_rule_set_free(&old);nf_domain_list_free(&old_names);return result;
    }
    nf_rule_set_free(&p->filters);nf_domain_list_free(&p->base_dns_names);
    p->filters=old;p->base_dns_names=old_names;
    if(result==NF_PACKET_RUNTIME_OK) {
        if(nf_packet_runtime_tick(runtime,now)!=NF_PACKET_RUNTIME_OK) {
            runtime->tx_session.recovery_compromised=1;
            runtime->tx_session.state=NF_IPFW_TX_DEGRADED;
            return NF_PACKET_RUNTIME_COMPROMISED;
        }
        return NF_PACKET_RUNTIME_APPLY_FAILED;
    }
    return result;
}
