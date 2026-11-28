/* Host-only packager; shares the console's actual selection implementation. */
#include "../src/active_base.h"
#include "../src/active_table.h"
#include "../src/policy_split.h"
#include "../src/domain_ip_database.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char *read_bytes(const char *path,size_t *n,size_t maximum){
    FILE *f=fopen(path,"rb");if(!f)return NULL;
    char *b=malloc(maximum+1u);if(!b){fclose(f);return NULL;}
    *n=fread(b,1,maximum+1u,f);
    if(ferror(f)||!*n||*n>maximum){free(b);b=NULL;}
    fclose(f);return b;
}
int main(int argc,char **argv){
    if(argc!=6)return 2;
    const char *g=!strcmp(argv[1],"deny")?"[firewall]\nmode=allow_internet_except\n":
                  !strcmp(argv[1],"allow")?"[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n":NULL;
    if(!g)return 2;
    size_t ln=0,dn=0,n=0,fn=0;
    char *list=read_bytes(argv[2],&ln,NF_CONFIG_MAX_BYTES),*db=read_bytes(argv[3],&dn,NF_DOMAIN_IP_DB_MAX_BYTES),*out=NULL,*final=NULL;
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    int rc=1;
    if(list&&db&&nf_policy_parse_split(g,strlen(g),list,ln,&p)==NF_POLICY_FILE_OK&&
       nf_domain_ip_apply(&p,db,dn)==0&&
       nf_active_base_encode(&p,list,ln,db,dn,&out,&n)==0&&
       nf_active_table_encode(p.runtime.mode,out,n,NULL,0,0,
           UINT64_C(1767225600),0,p.base_cidrs,p.base_cidr_count,&final,&fn)==0){
        FILE *f=fopen(argv[4],"wb");
        int official_ok=0,final_ok=0;
        if(f){
            size_t wrote=fwrite(out,1,n,f);
            int closed=fclose(f);
            official_ok=wrote==n&&closed==0;
        }
        f=fopen(argv[5],"wb");
        if(f){
            size_t wrote=fwrite(final,1,fn,f);
            int closed=fclose(f);
            final_ok=wrote==fn&&closed==0;
        }
        rc=official_ok&&final_ok?0:1;
    }
    free(list);free(db);free(out);free(final);nf_firewall_policy_free(&p);return rc;
}
