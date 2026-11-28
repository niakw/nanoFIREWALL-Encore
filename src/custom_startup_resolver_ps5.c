#include "custom_startup_resolver_ps5.h"
#include "custom_ip_cache.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define NF_CUSTOM_STARTUP_WORKERS 8u

typedef struct {
    const nf_firewall_policy *policy;
    const nf_domain_list *names;
    nf_dynamic_ipset *set;
    uint64_t now_ms;
    nf_dns_stop_fn stop;
    void *stop_ctx;
    atomic_size_t cursor;
    pthread_mutex_t lock;
    nf_custom_startup_report report;
} resolve_ctx;

static int cached_locked(const resolve_ctx *c,size_t index){
    for(size_t i=0;i<c->set->count;++i)
        if(c->set->items[i].domain_index==index&&c->set->items[i].expires_at_ms>c->now_ms)
            return 1;
    return 0;
}
static int append_result(nf_dns_resolution *dst,const nf_dns_resolution *src,nf_rule_family family){
    for(size_t i=0;i<src->count;++i){
        if(src->families[i]!=family||!nf_public_ip(family,src->addresses[i]))continue;
        int duplicate=0;
        for(size_t j=0;j<dst->count;++j)
            if(dst->families[j]==family&&!memcmp(dst->addresses[j],src->addresses[i],
               family==NF_RULE_AF_IPV4?4u:16u))duplicate=1;
        if(duplicate)continue;
        if(dst->count>=NF_DYNAMIC_IP_PER_DOMAIN_MAX)return -1;
        dst->families[dst->count]=family;
        memcpy(dst->addresses[dst->count++],src->addresses[i],family==NF_RULE_AF_IPV4?4u:16u);
    }
    if(src->count&&src->ttl_seconds&&(!dst->ttl_seconds||src->ttl_seconds<dst->ttl_seconds))
        dst->ttl_seconds=src->ttl_seconds;
    return 0;
}
static void *worker(void *opaque){
    resolve_ctx *c=opaque;
    for(;;){
        if(c->stop&&c->stop(c->stop_ctx))break;
        size_t index=atomic_fetch_add_explicit(&c->cursor,1,memory_order_relaxed);
        if(index>=c->names->count)break;
        if(!nf_policy_custom_eligible(c->policy,index))continue;
        pthread_mutex_lock(&c->lock);
        ++c->report.eligible;
        int cached=cached_locked(c,index);
        if(cached)++c->report.cached;
        pthread_mutex_unlock(&c->lock);
        if(cached)continue;

        nf_dns_resolution merged={0},part={0};
        pthread_mutex_lock(&c->lock);++c->report.attempted;pthread_mutex_unlock(&c->lock);
        if(nf_ps5_local_dns_fallback(c->names->items[index],1,&part,c->stop,c->stop_ctx)==0)
            if(append_result(&merged,&part,NF_RULE_AF_IPV4)!=0)merged.count=0;
        memset(&part,0,sizeof(part));
        if((!c->stop||!c->stop(c->stop_ctx))&&
           nf_ps5_local_dns_fallback(c->names->items[index],28,&part,c->stop,c->stop_ctx)==0)
            if(append_result(&merged,&part,NF_RULE_AF_IPV6)!=0)merged.count=0;

        pthread_mutex_lock(&c->lock);
        if(merged.count&&merged.ttl_seconds&&
           nf_dynamic_ipset_replace(c->set,index,c->now_ms,merged.ttl_seconds,
                                    merged.families,merged.addresses,merged.count)==NF_DYNAMIC_IP_OK){
            ++c->report.resolved;c->report.addresses+=merged.count;
        }else ++c->report.failed;
        pthread_mutex_unlock(&c->lock);
    }
    return NULL;
}
int nf_custom_startup_resolve(const nf_firewall_policy *p,nf_dynamic_ipset *set,uint64_t now,
                              nf_dns_stop_fn stop,void *stop_ctx,nf_custom_startup_report *report){
    if(!p||!set||!report)return -1;
    memset(report,0,sizeof(*report));
    const nf_domain_list *names=nf_custom_domains(p);
    if(!names||!names->count)return 0;
    resolve_ctx c={.policy=p,.names=names,.set=set,.now_ms=now,.stop=stop,.stop_ctx=stop_ctx};
    atomic_init(&c.cursor,0);
    if(pthread_mutex_init(&c.lock,NULL)!=0)return -1;
    size_t workers=names->count<NF_CUSTOM_STARTUP_WORKERS?names->count:NF_CUSTOM_STARTUP_WORKERS;
    pthread_t threads[NF_CUSTOM_STARTUP_WORKERS];size_t started=0;
    for(size_t i=0;i<workers;++i)
        if(pthread_create(&threads[started],NULL,worker,&c)==0)++started;
    if(!started){pthread_mutex_destroy(&c.lock);return -1;}
    for(size_t i=0;i<started;++i)pthread_join(threads[i],NULL);
    *report=c.report;
    pthread_mutex_destroy(&c.lock);
    return (stop&&stop(stop_ctx))?-1:0;
}
