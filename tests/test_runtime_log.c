#define _POSIX_C_SOURCE 200809L
#include "../src/runtime_log.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void) {
    char dir[]="/tmp/nf-log-XXXXXX";
    assert(mkdtemp(dir));
    char path[256], prev[256];
    assert(snprintf(path,sizeof(path),"%s/current",dir)>0);
    assert(snprintf(prev,sizeof(prev),"%s/previous",dir)>0);
    assert(nf_log_open(path,prev)==0);
    assert(nf_log_puts("first session")>0);
    nf_log_close();
    assert(nf_log_open(path,prev)==0);
    assert(nf_log_printf("second session %d\n",42)>0);
    nf_log_close();
    char line[256];
    FILE *f=fopen(prev,"r");assert(f);assert(fgets(line,sizeof(line),f));
    assert(strstr(line,"first session"));fclose(f);
    f=fopen(path,"r");assert(f);assert(fgets(line,sizeof(line),f));
    assert(strstr(line,"second session 42"));fclose(f);
    assert(nf_reject_log_open(path,prev)==0);
    char payload[900];memset(payload,'x',sizeof(payload)-1);payload[sizeof(payload)-1]=0;
    for(unsigned i=0;i<1600;++i)assert(nf_reject_log_printf("%s",payload)>0);
    nf_reject_log_close();
    struct stat st;assert(!stat(path,&st)&&st.st_size<=NF_TRAFFIC_LOG_MAX);
    assert(!stat(prev,&st)&&st.st_size<=NF_TRAFFIC_LOG_MAX);
    assert(truncate(prev,NF_TRAFFIC_LOG_MAX+1)==0);
    assert(nf_log_prune_traffic(path,prev)==0);\n    assert(!stat(prev,&st)&&st.st_size==0);
    assert(nf_log_open(path,prev)==0);nf_log_close();
    /* Oversized traffic current was pruned, so previous may not exist yet. */
    f=fopen(prev,"w");assert(f);fclose(f);
    assert(truncate(prev,NF_MAIN_LOG_MAX+1)==0);
    assert(nf_log_open(path,prev)==0);nf_log_close();
    assert(!stat(prev,&st)&&st.st_size<=NF_MAIN_LOG_MAX);
    assert(unlink(path)==0);assert(symlink(prev,path)==0);
    assert(nf_log_open(path,prev)!=0);
    assert(unlink(path)==0);

    /* Pruning must never follow a symlink to another file. */
    char target[256];assert(snprintf(target,sizeof(target),"%s/target",dir)>0);
    f=fopen(target,"w");assert(f);fputs("sentinel",f);fclose(f);
    assert(unlink(prev)==0);assert(symlink(target,prev)==0);
    assert(nf_log_prune_traffic(path,prev)!=0);
    f=fopen(target,"r");assert(f);assert(fgets(line,sizeof(line),f));
    assert(strstr(line,"sentinel"));fclose(f);
    assert(unlink(prev)==0);

    /* Hard-linked log paths are rejected before any truncate/write. */
    f=fopen(prev,"w");assert(f);fputs("linked",f);fclose(f);
    char alias[256];assert(snprintf(alias,sizeof(alias),"%s/alias",dir)>0);
    assert(link(prev,alias)==0);
    assert(nf_log_prune_traffic(path,prev)!=0);
    f=fopen(alias,"r");assert(f);assert(fgets(line,sizeof(line),f));
    assert(strstr(line,"linked"));fclose(f);
    assert(unlink(alias)==0);assert(unlink(prev)==0);assert(unlink(target)==0);assert(rmdir(dir)==0);
    return 0;
}
