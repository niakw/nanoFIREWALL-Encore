#include "../src/database_update.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
static const char manifest[]=NF_DB_MANIFEST_HEADER
"allow-ip.db\t3\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
"deny-ip.db\t3\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
static int calls;
static int bad;
static int fetch(void *ctx,const char *name,char *buf,size_t cap,size_t *n) {
    (void)ctx;++calls;
    const char *s=!strcmp(name,"domain-ip-manifest.tsv")?manifest:bad?"abd":"abc";
    *n=strlen(s);assert(*n<=cap);memcpy(buf,s,*n);return 0;
}
int main(void) {
    nf_db_entry e;
    assert(nf_db_manifest_entry(manifest,strlen(manifest),NF_MODE_ALLOW_INTERNET_EXCEPT,&e)==0);
    assert(nf_db_verify(&e,"abc",3));assert(!nf_db_verify(&e,"abd",3));
    assert(nf_db_manifest_entry(manifest,strlen(manifest)-1,NF_MODE_ALLOW_INTERNET_EXCEPT,&e)!=0);
    char *out=NULL;size_t size=0;
    assert(nf_db_fetch_update(NF_MODE_ALLOW_INTERNET_EXCEPT,"abc",3,fetch,NULL,&out,&size)==0&&calls==1);
    assert(nf_db_fetch_update(NF_MODE_ALLOW_INTERNET_EXCEPT,"abd",3,fetch,NULL,&out,&size)==1&&size==3&&calls==3);
    free(out);bad=1;
    assert(nf_db_fetch_update(NF_MODE_ALLOW_INTERNET_EXCEPT,"abd",3,fetch,NULL,&out,&size)==-1&&!out);
    return 0;
}
