#include "native_https_ps5.h"
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include "github_https_roots.inc"

/* The SDK exports these APIs; ABI and certificate rejection tests must be
 * measured on 13.60 before setting nonzero evidence. No INI bypass. */
static const uint64_t https_evidence_id=0;
int nf_https_ready(const nf_https_context *c) {
    return c&&c->major==13&&c->minor==60&&https_evidence_id!=0;
}
typedef struct {char *ptr;size_t size;} ssl_data;
#define FN(name,ret,args) ret (*name) args
typedef struct {
    FN(net_init,int,(void)); FN(net_term,int,(void));
    FN(pool_create,int,(const char *,int,int)); FN(pool_destroy,int,(int));
    FN(ssl_init,int,(size_t)); FN(ssl_term,int,(int));
    FN(ssl_load,int,(int,int,const ssl_data **,const ssl_data *,const ssl_data *));
    FN(ssl_unload,int,(int));
    FN(http_init,int,(int,int,size_t)); FN(http_term,int,(int));
    FN(template_create,int,(int,const char *,int,int)); FN(template_delete,int,(int));
    FN(tls_enable,int,(int,uint32_t)); FN(redirect,int,(int,int));
    FN(header_max,int,(int,size_t));
    FN(resolve_timeout,int,(int,uint32_t)); FN(connect_timeout,int,(int,uint32_t));
    FN(send_timeout,int,(int,uint32_t)); FN(recv_timeout,int,(int,uint32_t));
    FN(connection,int,(int,const char *,int)); FN(connection_delete,int,(int));
    FN(request,int,(int,int,const char *,uint64_t)); FN(request_delete,int,(int));
    FN(send,int,(int,const void *,size_t)); FN(status,int,(int,int *));
    FN(read,int,(int,void *,size_t));
} api;
#undef FN
#define BIND(field,module,symbol) do { *(void **)(&a.field)=dlsym(module,symbol); if(!a.field)goto done; } while(0)
int nf_https_fetch(void *opaque,const char *name,char *out,size_t capacity,size_t *size) {
    if(!nf_https_ready(opaque)||!name||!out||!capacity||!size||
       (strcmp(name,"domain-ip-manifest.tsv")&&strcmp(name,"deny-ip.db")&&strcmp(name,"allow-ip.db")))return -1;
    *size=0;
    char url[256];
    int n=snprintf(url,sizeof(url),"https://raw.githubusercontent.com/niakw/nanoFirewall-Encore/main/intel/generated/%s",name);
    if(n<0||(size_t)n>=sizeof(url))return -1;
    void *net=NULL,*sslmod=NULL,*httpmod=NULL;
    api a={0};
    int initialized=0,pool=-1,ssl=-1,http=-1,tmpl=-1,conn=-1,req=-1,certs=0,rc=-1;
    net=dlopen("libSceNet.sprx",RTLD_LAZY|RTLD_LOCAL);
    sslmod=dlopen("libSceSsl.sprx",RTLD_LAZY|RTLD_LOCAL);
    httpmod=dlopen("libSceHttp.sprx",RTLD_LAZY|RTLD_LOCAL);
    if(!net||!sslmod||!httpmod)goto done;
    BIND(net_init,net,"sceNetInit");BIND(net_term,net,"sceNetTerm");
    BIND(pool_create,net,"sceNetPoolCreate");BIND(pool_destroy,net,"sceNetPoolDestroy");
    BIND(ssl_init,sslmod,"sceSslInit");BIND(ssl_term,sslmod,"sceSslTerm");
    BIND(ssl_load,sslmod,"sceSslLoadCert");BIND(ssl_unload,sslmod,"sceSslUnloadCert");
    BIND(http_init,httpmod,"sceHttpInit");BIND(http_term,httpmod,"sceHttpTerm");
    BIND(template_create,httpmod,"sceHttpCreateTemplate");BIND(template_delete,httpmod,"sceHttpDeleteTemplate");
    BIND(tls_enable,httpmod,"sceHttpsEnableOption");BIND(redirect,httpmod,"sceHttpSetAutoRedirect");
    BIND(header_max,httpmod,"sceHttpSetResponseHeaderMaxSize");
    BIND(resolve_timeout,httpmod,"sceHttpSetResolveTimeOut");BIND(connect_timeout,httpmod,"sceHttpSetConnectTimeOut");
    BIND(send_timeout,httpmod,"sceHttpSetSendTimeOut");BIND(recv_timeout,httpmod,"sceHttpSetRecvTimeOut");
    BIND(connection,httpmod,"sceHttpCreateConnectionWithURL");BIND(connection_delete,httpmod,"sceHttpDeleteConnection");
    BIND(request,httpmod,"sceHttpCreateRequestWithURL");BIND(request_delete,httpmod,"sceHttpDeleteRequest");
    BIND(send,httpmod,"sceHttpSendRequest");BIND(status,httpmod,"sceHttpGetStatusCode");BIND(read,httpmod,"sceHttpReadData");
    if(a.net_init()!=0)goto done;
    initialized=1;
    if((pool=a.pool_create("nf-db-https",64*1024,0))<0)goto done;
    if((ssl=a.ssl_init(512*1024))<0)goto done;
    ssl_data roots[]={{g_ampr_ca_isrg_root_x1,sizeof(g_ampr_ca_isrg_root_x1)-1},
                      {g_ampr_ca_usertrust_ecc,sizeof(g_ampr_ca_usertrust_ecc)-1}};
    const ssl_data *list[]={&roots[0],&roots[1]};
    if(a.ssl_load(ssl,2,list,NULL,NULL)!=0)goto done;
    certs=1;
    if((http=a.http_init(pool,ssl,256*1024))<0)goto done;
    if((tmpl=a.template_create(http,"nanoFirewall-Encore/1",2,0))<0)goto done;
    /* Server, hostname, validity dates, known CA and SNI. Candidate mask:
     * verify exact PS5 meaning with negative TLS qualification cases. */
    if(a.tls_enable(tmpl,0xbdu)!=0||a.redirect(tmpl,0)!=0||
       a.header_max(tmpl,32768)!=0||a.resolve_timeout(tmpl,2000000)!=0||
       a.connect_timeout(tmpl,2000000)!=0||a.send_timeout(tmpl,2000000)!=0||
       a.recv_timeout(tmpl,2000000)!=0)goto done;
    if((conn=a.connection(tmpl,url,0))<0||(req=a.request(conn,0,url,0))<0)goto done;
    int status=0;
    if(a.send(req,NULL,0)!=0||a.status(req,&status)!=0||status!=200)goto done;
    for(;;) {
        char chunk[4096];int got=a.read(req,chunk,sizeof(chunk));
        if(got<0||(size_t)got>sizeof(chunk)||(size_t)got>capacity-*size)goto done;
        if(!got)break;
        memcpy(out+*size,chunk,(size_t)got);*size+=(size_t)got;
    }
    if(*size)rc=0;
done:
    if(req>=0&&a.request_delete(req)!=0)rc=-1;
    if(conn>=0&&a.connection_delete(conn)!=0)rc=-1;
    if(tmpl>=0&&a.template_delete(tmpl)!=0)rc=-1;
    if(http>=0&&a.http_term(http)!=0)rc=-1;
    if(certs&&a.ssl_unload(ssl)!=0)rc=-1;
    if(ssl>=0&&a.ssl_term(ssl)!=0)rc=-1;
    if(pool>=0&&a.pool_destroy(pool)!=0)rc=-1;
    if(initialized&&a.net_term()!=0)rc=-1;
    if(httpmod)dlclose(httpmod);
    if(sslmod)dlclose(sslmod);
    if(net)dlclose(net);
    if(rc!=0)*size=0;
    return rc;
}
#undef BIND
