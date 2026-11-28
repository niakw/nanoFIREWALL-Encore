/* Host-only packager; shares the console's actual selection implementation. */
#include "../src/active_base.h"
#include "../src/policy_split.h"
#include "../src/domain_ip_database.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char *read_bytes(const char *path,size_t *n){
    FILE *f=fopen(path,"rb");if(!f)return NULL;
    char *b=malloc(NF_CONFIG_MAX_BYTES+1u);if(!b){fclose(f);return NULL;}
    *n=fread(b,1,NF_CONFIG_MAX_BYTES+1u,f);
    if(ferror(f)||!*n||*n>NF_CONFIG_MAX_BYTES){free(b);b=NULL;}
    fclose(f);return b;
}
int main(int argc,char **argv){
    if(argc!=5)return 2;
    const char *g=!strcmp(argv[1],"deny")?"[firewall]\nmode=allow_internet_except\n":
                  !strcmp(argv[1],"allow")?"[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n":NULL;
    if(!g)return 2;
    size_t ln=0,dn=0,n=0;char *list=read_bytes(argv[2],&ln),*db=read_bytes(argv[3],&dn),*out=NULL;
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    int rc=1;
    if(list&&db&&nf_policy_parse_split(g,strlen(g),list,ln,&p)==NF_POLICY_FILE_OK&&
       nf_domain_ip_apply(&p,db,dn)==0&&nf_active_base_encode(&p,list,ln,db,dn,&out,&n)==0){
        FILE *f=fopen(argv[4],"wb");
        if(f){int good=fwrite(out,1,n,f)==n;rc=fclose(f)==0&&good?0:1;}
    }
    free(list);free(db);free(out);nf_firewall_policy_free(&p);return rc;
}
